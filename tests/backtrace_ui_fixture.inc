// Production Call Stack presentation with authored snapshots and a detached
// debugger. Actions must reject these snapshots; no target or user clipboard is
// touched. Optional capture uses the production DX11 renderer offscreen.
#include "ui_capture.h"

static void checkBacktraceWorkbench(const std::string& path) { return ds::DebuggerViewUiFixtureAccess::checkBacktraceWorkbench(path); }

void ds::DebuggerViewUiFixtureAccess::checkBacktraceWorkbench(const std::string& path) {
    Fixture f(path, false);
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID();
    ImGui::GetIO().ClearInputKeys();
    ImGui::GetIO().ClearInputMouse();
    ImGui::GetIO().AddMousePosEvent(-100, -100);

    DbgSnapshot paused;
    paused.state = DbgState::Paused;
    paused.registersValid = true;
    paused.pid = 0xfffffff0; paused.sessionGeneration = 701;
    paused.activeTid = 41; paused.tid = 99;
    paused.regs.rip = 0x140001130;
    paused.regs.rsp = 0x28f080; paused.regs.rbp = 0x28f100;
    paused.stackRevision = 18; paused.stackTid = paused.activeTid;
    paused.stackRip = paused.regs.rip; paused.stackRsp = paused.regs.rsp;
    paused.stackRbp = paused.regs.rbp;
    DbgModule module;
    module.name = "authored-ui-fixture.exe";
    module.base = 0x140000000; module.size = 0x10000; module.loadGeneration = 7;
    paused.modules = {module};
    paused.frames = {
        {paused.regs.rip, paused.regs.rbp, paused.regs.rsp, "parse_reply"},
        {0x140001285, 0x28f180, 0x28f120, "read_settings"},
        {0x140002105, 0x28f200, 0x28f1a0, "initialize_session"},
        {0x140003180, 0x28f290, 0x28f220, "main"},
    };
    std::string visibleText;
    ImVec2 size(920, 360);
    const char* title = "Backtrace QA - authored snapshot / detached debugger";
    auto paint = [&] {
        f.tab->frameSnap_ = &paused;
        frame([&] {
            ImGui::LogToBuffer();
            f.tab->renderCallStack(f.ctx);
            visibleText = ImGui::GetCurrentContext()->LogBuffer.c_str();
            ImGui::LogFinish();
        }, title, size);
        CHECK(ImGui::GetCurrentContext()->ErrorCountCurrentFrame == 0);
    };
    paint(); paint();
    CHECK(f.tab->callStackReal_);
    CHECK(f.tab->callStack_.size() == 4);
    CHECK(f.tab->callStack_[0].pc == paused.regs.rip);
    CHECK(f.tab->callStack_[1].pc == 0x140001285);
    CHECK(f.tab->callStack_[1].module == "authored-ui-fixture.exe+0x1284");
    CHECK(visibleText.find("Backtrace / TID 41 / unwound callers") != std::string::npos);
    CHECK(visibleText.find("parse_reply") != std::string::npos);
    CHECK(visibleText.find("read_settings") != std::string::npos);
    CHECK(visibleText.find("Current") != std::string::npos);
    CHECK(visibleText.find("Caller") != std::string::npos);
    CHECK(visibleText.find("Possible CALL") != std::string::npos);

    // Observed instances retain ancestry across completed calls. An open call,
    // an interrupted call and an unmatched return stay visibly distinct.
    CallObservation rootCall;
    rootCall.sequence = 1; rootCall.tid = 41;
    rootCall.source = 0x140002100; rootCall.callee = 0x140001200;
    rootCall.continuation = 0x140002105; rootCall.returnSlot = 0x28f0f8;
    rootCall.returnWidth = 8;
    CallObservation childCall = rootCall;
    childCall.sequence = 2; childCall.parentSequence = 1; childCall.depth = 1;
    childCall.parentCallSource = rootCall.source; childCall.parentCallee = rootCall.callee;
    childCall.source = 0x140001280; childCall.callee = 0x140001100;
    childCall.continuation = 0x140001285; childCall.returnSlot = 0x28f078;
    childCall.state = CallObservation::State::Returned;
    childCall.retSource = 0x14000116f; childCall.destination = childCall.continuation;
    childCall.returnSequence = 1;
    CallObservation interruptedCall = childCall;
    interruptedCall.sequence = 3; interruptedCall.state = CallObservation::State::Interrupted;
    interruptedCall.source = 0x140001290; interruptedCall.callee = 0x140001800;
    interruptedCall.continuation = 0x140001295;
    interruptedCall.returnSequence = interruptedCall.retSource = interruptedCall.destination = 0;
    paused.calls = {rootCall, childCall, interruptedCall};
    ReturnObservation matchedReturn{1, 41, childCall.retSource, childCall.destination, 0x28f078, 0x28f080};
    matchedReturn.callSequence = 2; matchedReturn.parentCallSequence = 1; matchedReturn.callDepth = 1;
    matchedReturn.callSource = childCall.source; matchedReturn.callee = childCall.callee;
    matchedReturn.continuation = childCall.continuation;
    matchedReturn.parentCallSource = rootCall.source; matchedReturn.parentCallee = rootCall.callee;
    paused.returns = {matchedReturn, {2, 99, 0x14000412f, 0x140005185, 0x28e000, 0x28e008}};
    size = ImVec2(920, 620);
    ImGuiWindow* historyWindow = ImGui::FindWindowByName(title);
    CHECK(historyWindow != nullptr);
    if (historyWindow) CHECK(historyWindow->StateStorage.GetInt(historyWindow->GetID("observed_chain_mode"), -1) == 2);
    if (historyWindow) historyWindow->StateStorage.SetInt(historyWindow->GetID("observed_chain_mode"), 0);
    paint(); paint();
    CHECK(visibleText.find("Observed calls / returns") != std::string::npos);
    CHECK(visibleText.find("#2 < #1 / d1") != std::string::npos);
    CHECK(visibleText.find("parent ?") != std::string::npos);
    CHECK(visibleText.find("Open") != std::string::npos);
    CHECK(visibleText.find("Interrupted") != std::string::npos);
    CHECK(visibleText.find("0x14000116F") != std::string::npos);
    CHECK(visibleText.find("0x140001285") != std::string::npos);
    CHECK(visibleText.find("Returned to") != std::string::npos);
    const int historyView = f.tab->mainView_;
    const uint64_t historyCursor = f.tab->cursorVA_;
    auto rejectHistoryNavigation = [&](const char* tableName, int column, const char* status, int rowsBeforeEnd = 0) {
        if (!historyWindow) return;
        ImGuiTable* table = ImGui::TableFindByID(historyWindow->GetID(tableName));
        CHECK(table != nullptr);
        if (!table) return;
        const float x = table->Columns[column].WorkMinX + 8 * theme::UiScale();
        const float y = table->RowPosY1 - rowsBeforeEnd * (table->RowPosY2 - table->RowPosY1) +
            ImGui::GetStyle().CellPadding.y + ImGui::GetTextLineHeight() * 0.5f;
        ImGui::FocusWindow(table->InnerWindow);
        ImGui::GetIO().AddMousePosEvent(x, y); paint(); paint();
        ImGui::GetIO().AddMouseButtonEvent(ImGuiMouseButton_Left, true); paint();
        ImGui::GetIO().AddMouseButtonEvent(ImGuiMouseButton_Left, false); paint(); paint();
        CHECK(f.tab->mainView_ == historyView && f.tab->cursorVA_ == historyCursor);
        CHECK(f.tab->callStackStatus_.find(status) != std::string::npos);
        ImGui::GetIO().AddMousePosEvent(-100, -100);
        f.tab->callStackStatus_.clear();
        paint();
    };
    rejectHistoryNavigation("observed_calls", 2, "Call navigation retired");
    char returnCapture[MAX_PATH]{};
    const bool captureHistory = GetEnvironmentVariableA("DS_BACKTRACE_CAPTURE_DIR", returnCapture, MAX_PATH) != 0;
    if (captureHistory) {
        std::filesystem::create_directories(returnCapture);
        std::string error;
        CHECK(ds::test::captureUiFrame(std::filesystem::path(returnCapture) / "observed-call-chain.bmp", &error));
    }
    if (historyWindow) historyWindow->StateStorage.SetInt(historyWindow->GetID("observed_chain_mode"), 1);
    paint(); paint();
    CHECK(visibleText.find("Unmatched") != std::string::npos);
    CHECK(visibleText.find("#2 < #1 / d1") != std::string::npos);
    CHECK(visibleText.find("0x140001280") != std::string::npos);
    CHECK(visibleText.find("0x14000412F") != std::string::npos);
    rejectHistoryNavigation("observed_returns", 1, "Return navigation retired");
    if (captureHistory) {
        std::string error;
        CHECK(ds::test::captureUiFrame(std::filesystem::path(returnCapture) / "observed-returns.bmp", &error));
    }

    // Stale cached names do not own a live symbol session. This detached
    // fixture must reject them while preserving the observed return addresses;
    // it must never enumerate a process or read its export table.
    f.tab->symAttached_ = true;
    f.tab->symPid_ = f.tab->liveModulesPid_ = paused.pid;
    f.tab->liveModules_ = {{module.name, module.base, module.size, {}}};
    f.tab->liveExports_.retire();
    f.tab->symCacheLive_[rootCall.callee] = "read_settings";
    f.tab->symCacheLive_[childCall.callee] = "parse_reply";
    f.tab->symCacheLive_[childCall.destination] = "read_settings+0x85";
    CallObservation recursiveCall = childCall;
    recursiveCall.sequence = 4; recursiveCall.parentSequence = 2; recursiveCall.depth = 2;
    recursiveCall.parentCallSource = childCall.source; recursiveCall.parentCallee = childCall.callee;
    recursiveCall.source = childCall.callee + 0x10;
    recursiveCall.continuation = recursiveCall.destination = childCall.callee + 0x15;
    recursiveCall.returnSlot -= 0x40;
    recursiveCall.returnSequence = 3;
    f.tab->symCacheLive_[recursiveCall.destination] = "parse_reply+0x15";
    paused.calls = {rootCall, childCall, recursiveCall};
    paused.returns = {matchedReturn};
    if (historyWindow) historyWindow->StateStorage.SetInt(historyWindow->GetID("observed_chain_mode"), 2);
    CHECK(f.tab->symbolFor(f.ctx, childCall.destination, true).empty());
    CHECK(f.tab->symbolFor(f.ctx, recursiveCall.destination, true).empty());
    paint(); paint();
    auto unknownReturnCount = [&] {
        constexpr std::string_view label = "Return to Unknown function";
        size_t count = 0;
        for (size_t offset = 0; (offset = visibleText.find(label, offset)) != std::string::npos;
             offset += label.size()) ++count;
        return count;
    };
    CHECK(visibleText.find("read_settings") != std::string::npos);
    CHECK(visibleText.find("parse_reply") != std::string::npos);
    CHECK(visibleText.find("#2") != std::string::npos && visibleText.find("#4") != std::string::npos);
    CHECK(visibleText.find("[parent unknown]") != std::string::npos);
    CHECK(unknownReturnCount() == 2);
    CHECK(visibleText.find("Return to read_settings+0x85") == std::string::npos);
    CHECK(visibleText.find("Return to parse_reply+0x15") == std::string::npos);
    CHECK(visibleText.find("0x140001285") != std::string::npos);
    CHECK(visibleText.find("0x140001115") != std::string::npos);
    auto treeExpanded = [&](uint64_t sequence) {
        const auto& state = f.tab->callTreeExpansion_[sequence % ReturnHistory::capacity];
        return state.call.sequence == sequence && state.open;
    };
    CHECK(treeExpanded(1) && treeExpanded(2) && treeExpanded(4));
    auto activateTreeControl = [&](const char* label) {
        if (!historyWindow) return;
        ImGui::FocusWindow(historyWindow);
        ImGui::ActivateItemByID(historyWindow->GetID(label));
        paint(); paint();
    };
    activateTreeControl("Collapse all");
    CHECK(!treeExpanded(1) && !treeExpanded(2) && !treeExpanded(4));
    CHECK(unknownReturnCount() == 0);
    activateTreeControl("Expand all");
    CHECK(treeExpanded(1) && treeExpanded(2) && treeExpanded(4));
    CHECK(unknownReturnCount() == 2);
    // The penultimate tree row is the outer child's return leaf. Its address links
    // must reject the same fabricated attachment as the flat history tables.
    rejectHistoryNavigation("observed_call_tree", 2, "navigation retired", 1);
    const auto treeTheme = theme::CurrentTheme();
    for (auto palette : {theme::ThemeId::Midnight, theme::ThemeId::Light}) {
        theme::ApplyTheme(palette);
        for (bool compact : {false, true}) {
            size = compact ? ImVec2(620, 480) : ImVec2(1100, 620);
            paint(); paint();
            CHECK(visibleText.find("parse_reply") != std::string::npos);
            if (historyWindow) {
                ImGuiTable* table = ImGui::TableFindByID(historyWindow->GetID("observed_call_tree"));
                CHECK(table && table->ColumnsCount == 4);
                if (compact && table && table->InnerWindow)
                    CHECK(table->InnerWindow->ScrollMax.x > 0);
            }
            if (captureHistory) {
                const std::string label = std::string("call-tree-") +
                    (palette == theme::ThemeId::Light ? "light" : "midnight") +
                    (compact ? "-compact.bmp" : "-desktop.bmp");
                std::string error;
                CHECK(ds::test::captureUiFrame(std::filesystem::path(returnCapture) / label, &error));
            }
        }
    }
    theme::ApplyTheme(treeTheme);
    size = ImVec2(920, 620);
    // A missing retained parent and a parent owned by a different thread must
    // both appear as roots; equal call IDs alone cannot establish ancestry.
    CallObservation missingParent = rootCall;
    missingParent.sequence = 5; missingParent.parentSequence = 90;
    missingParent.callee = 0x140008800; missingParent.source = 0x140008100;
    f.tab->symCacheLive_[missingParent.callee] = "";
    CallObservation foreignParent = missingParent;
    foreignParent.sequence = 6; foreignParent.parentSequence = rootCall.sequence;
    foreignParent.tid = 77;
    paused.calls = {rootCall, missingParent, foreignParent};
    paused.returns.clear();
    paint(); paint();
    CHECK(visibleText.find("Unknown function") != std::string::npos);
    CHECK(visibleText.find("[parent #90 not retained]") != std::string::npos);
    CHECK(visibleText.find("[parent #1 not retained]") != std::string::npos);
    CHECK(visibleText.find("0x140008800") != std::string::npos);
    CHECK(!f.ctx.debug.snapshot().attached());

    // Follow uses the selected thread's active invocation, with independent
    // identities for recursion. Updating the stop also exercises manual
    // expansion choices without injecting commands into the real debugger.
    const DbgSnapshot beforeFollow = paused;
    auto treeTable = [&]() -> ImGuiTable* {
        return historyWindow ? ImGui::TableFindByID(historyWindow->GetID("observed_call_tree")) : nullptr;
    };
    auto stepTo = [&](uint64_t rip, uint64_t rsp) {
        paused.regs.rip = paused.stackRip = rip;
        paused.regs.rsp = paused.stackRsp = rsp;
        ++paused.stackRevision;
        if (!paused.frames.empty()) {
            paused.frames[0].pc = rip;
            paused.frames[0].stackPtr = rsp;
        }
        paint(); paint();
    };
    auto activeCall = [](CallObservation call) {
        call.state = CallObservation::State::Active;
        call.retSource = call.destination = call.returnSequence = 0;
        return call;
    };
    auto captureFollow = [&](const char* name) {
        if (!captureHistory) return;
        std::string error;
        CHECK(ds::test::captureUiFrame(std::filesystem::path(returnCapture) / name, &error));
    };
    CHECK(f.tab->callTreeFollow_);
    paused.calls = {activeCall(rootCall)};
    stepTo(rootCall.callee, rootCall.returnSlot - 0x20);
    CHECK(f.tab->callTreeCurrentCall_.sequence == 1);
    CHECK(treeExpanded(1));
    activateTreeControl("Collapse all");
    CHECK(!treeExpanded(1));
    paint(); paint();
    CHECK(!treeExpanded(1)); // same-stop repaint preserves the analyst's choice

    paused.calls.push_back(activeCall(childCall));
    stepTo(childCall.callee, childCall.returnSlot - 0x20);
    CHECK(f.tab->callTreeCurrentCall_.sequence == 2);
    CHECK(treeExpanded(1) && treeExpanded(2));
    CallObservation otherThread = activeCall(recursiveCall);
    otherThread.sequence = 5; otherThread.parentSequence = 0; otherThread.tid = paused.tid;
    paused.calls.push_back(activeCall(recursiveCall));
    paused.calls.push_back(otherThread);
    stepTo(recursiveCall.callee, recursiveCall.returnSlot - 0x20);
    CHECK(paused.tid != paused.activeTid);
    CHECK(f.tab->callTreeCurrentCall_.sequence == 4);
    CHECK(f.tab->callTreeCurrentCall_.tid == paused.activeTid);
    CHECK(treeExpanded(1) && treeExpanded(2) && treeExpanded(4));
    CHECK(treeTable() && treeTable()->InnerWindow->Scroll.x == 0);
    CHECK(visibleText.find("Current") != std::string::npos);
    captureFollow("call-tree-follow-recursive.bmp");
    activateTreeControl("Collapse all");
    CHECK(!treeExpanded(1) && !treeExpanded(2) && !treeExpanded(4));
    stepTo(paused.regs.rip + 1, paused.regs.rsp);
    CHECK(treeExpanded(1) && treeExpanded(2) && treeExpanded(4));

    activateTreeControl("Follow current call");
    CHECK(!f.tab->callTreeFollow_);
    activateTreeControl("Collapse all");
    stepTo(paused.regs.rip + 1, paused.regs.rsp);
    CHECK(!treeExpanded(1) && !treeExpanded(2) && !treeExpanded(4));
    CHECK(f.tab->callTreeCurrentCall_.sequence == 4); // highlighting remains factual
    activateTreeControl("Follow current call");
    CHECK(f.tab->callTreeFollow_);
    CHECK(treeExpanded(1) && treeExpanded(2) && treeExpanded(4));

    paused.calls[2] = recursiveCall;
    stepTo(recursiveCall.destination, recursiveCall.returnSlot + 8);
    CHECK(f.tab->callTreeCurrentCall_.sequence == 2);
    CHECK(treeExpanded(1) && treeExpanded(2));
    captureFollow("call-tree-follow-return.bmp");
    paused.calls[1] = childCall;
    stepTo(childCall.destination, childCall.returnSlot + 8);
    CHECK(f.tab->callTreeCurrentCall_.sequence == 1);
    paused.calls[0].state = CallObservation::State::Returned;
    paused.calls[0].destination = rootCall.continuation;
    stepTo(rootCall.continuation, rootCall.returnSlot + 8);
    CHECK(f.tab->callTreeCurrentCall_.sequence == 0);
    CHECK(visibleText.find("Current call not recorded") != std::string::npos);
    for (auto& call : paused.calls) call.state = CallObservation::State::Interrupted;
    stepTo(rootCall.callee, rootCall.returnSlot - 0x20);
    CHECK(f.tab->callTreeCurrentCall_.sequence == 0);
    CHECK(visibleText.find("Current call not recorded") != std::string::npos);

    // Active history whose return slot is below the present SP cannot claim
    // the instruction is still inside that invocation.
    paused.calls = {activeCall(rootCall)};
    stepTo(rootCall.continuation, rootCall.returnSlot + 8);
    CHECK(f.tab->callTreeCurrentCall_.sequence == 0);

    // Follow brings a newly current row into view beyond the retained history.
    // With follow disabled, an explicit scroll position survives the next step.
    activateTreeControl("Follow current call");
    CHECK(!f.tab->callTreeFollow_);
    paused.calls.clear();
    for (uint64_t i = 10; i < 40; ++i) {
        CallObservation older = childCall;
        older.sequence = i; older.parentSequence = 0;
        paused.calls.push_back(older);
    }
    CallObservation distantCurrent = activeCall(rootCall);
    distantCurrent.sequence = 90;
    paused.calls.push_back(distantCurrent);
    stepTo(rootCall.callee, rootCall.returnSlot - 0x20);
    if (auto* table = treeTable()) ImGui::SetScrollY(table->InnerWindow, 0);
    paint(); paint();
    CHECK(treeTable() && treeTable()->InnerWindow->Scroll.y == 0);
    stepTo(paused.regs.rip + 1, paused.regs.rsp);
    CHECK(treeTable() && treeTable()->InnerWindow->Scroll.y == 0);
    CHECK(f.tab->callTreeCurrentCall_.sequence == 90);
    activateTreeControl("Follow current call");
    CHECK(f.tab->callTreeFollow_);
    paint(); paint();
    CHECK(treeTable() && treeTable()->InnerWindow->Scroll.y > 0);
    CHECK(visibleText.find("#90") != std::string::npos);

    // A module replacement or new debug session retires expansion ownership,
    // even if an authored successor reuses the same observed call identity.
    activateTreeControl("Collapse all");
    CHECK(!treeExpanded(90));
    ++paused.modules[0].loadGeneration;
    paint(); paint();
    CHECK(treeExpanded(90));
    CHECK(f.tab->callTreeCurrentCall_.sequence == 90);
    activateTreeControl("Collapse all");
    ++paused.sessionGeneration;
    paint(); paint();
    CHECK(treeExpanded(90));
    CHECK(f.tab->callTreeTarget_.sessionGeneration == paused.sessionGeneration);

    // Deep ancestry needs horizontal following, but returning to its root
    // restores the normal left edge instead of leaving the function header cut.
    paused.calls.clear();
    for (uint64_t depth = 0; depth < 40; ++depth) {
        CallObservation deep = activeCall(rootCall);
        deep.sequence = 100 + depth;
        deep.parentSequence = depth ? deep.sequence - 1 : 0;
        deep.depth = static_cast<uint32_t>(depth);
        deep.returnSlot -= depth * 0x40;
        paused.calls.push_back(deep);
    }
    stepTo(rootCall.callee, paused.calls.back().returnSlot - 0x20);
    paint(); paint();
    CHECK(f.tab->callTreeCurrentCall_.sequence == 139);
    CHECK(treeTable() && treeTable()->InnerWindow->Scroll.x > 0);
    for (size_t i = 1; i < paused.calls.size(); ++i)
        paused.calls[i].state = CallObservation::State::Returned;
    stepTo(rootCall.callee + 1, rootCall.returnSlot - 0x20);
    paint(); paint();
    CHECK(f.tab->callTreeCurrentCall_.sequence == 100);
    CHECK(treeTable() && treeTable()->InnerWindow->Scroll.x == 0);

    paused.calls.clear();
    paint(); paint();
    CHECK(f.tab->callTreeCurrentCall_.sequence == 0);
    CHECK(visibleText.find("Current call not recorded") != std::string::npos);
    paused = beforeFollow;

    f.tab->symAttached_ = false;
    f.tab->symPid_ = f.tab->liveModulesPid_ = 0;
    f.tab->liveModules_.clear();
    f.tab->liveExports_.retire();
    f.tab->symCacheLive_.clear();
    f.tab->callStackCacheValid_ = false;
    if (historyWindow) historyWindow->StateStorage.SetInt(historyWindow->GetID("observed_chain_mode"), 0);
    paused.calls.clear();
    paused.returns.clear();
    size = ImVec2(920, 360);
    paint();

    const auto copied = f.tab->copyBacktrace(paused);
    CHECK(copied.find("PID 4294967280 | session 701 | TID 41 | x64") != std::string::npos);
    CHECK(copied.find("#0  current  0x140001130") != std::string::npos);
    CHECK(copied.find("#1  return continuation  0x140001285") != std::string::npos);
    CHECK(copied.find("read_settings") != std::string::npos);
    CHECK(copied.find("not a recording of earlier execution") != std::string::npos);

    // A retained frame, button activation and clipboard click must all refuse
    // an unrelated real debugger, even when the authored view remains paused.
    const int originalView = f.tab->mainView_;
    const uint64_t originalCursor = f.tab->cursorVA_;
    CHECK(!f.tab->navigateCallFrame(f.ctx, 1));
    CHECK(f.tab->mainView_ == originalView && f.tab->cursorVA_ == originalCursor);
    ImGuiWindow* window = ImGui::FindWindowByName(title);
    CHECK(window != nullptr);
    if (window) {
        ImGui::FocusWindow(window);
        ImGui::ActivateItemByID(window->GetID("Caller"));
        paint();
        CHECK(f.tab->mainView_ == originalView && f.tab->cursorVA_ == originalCursor);
        const std::string clipboard = ImGui::GetClipboardText();
        ImGui::ActivateItemByID(window->GetID("Copy backtrace"));
        paint();
        CHECK(std::string(ImGui::GetClipboardText()) == clipboard);
        CHECK(f.tab->callStackStatus_.find("Copy retired") != std::string::npos);
    }

    // Same-size stacks with identical PC/SP but a new revision cannot reuse an
    // old caller. A displayed-thread change cannot use event-thread frames.
    ++paused.stackRevision;
    paused.frames[1].pc = 0x1400012a5;
    paused.frames[1].name = "read_configuration";
    paint();
    CHECK(f.tab->callStack_[1].pc == 0x1400012a5);
    CHECK(f.tab->callStack_[1].name == "read_configuration");
    const auto beforeThread = paused;
    ++paused.activeTid;
    paint();
    CHECK(!f.tab->callStackReal_ && f.tab->callStack_.size() == 1);
    CHECK(visibleText.find("current frame only") != std::string::npos);
    CHECK(f.tab->copyBacktrace(beforeThread).empty());
    paused = beforeThread;
    ++paused.modules[0].loadGeneration;
    paint();
    CHECK(f.tab->callStackStop_.modules[0].generation == paused.modules[0].loadGeneration);

    // Copy is honest about an explicitly inferred stack value. These candidates
    // cannot enable Caller/Younger ordering in the production presentation.
    paused.frames.resize(1);
    ++paused.stackRevision;
    paint();
    CHECK(!f.tab->callStackReal_ && f.tab->callStack_.size() == 1);
    auto candidate = f.tab->callStack_.front();
    candidate.pc = 0x140001285; candidate.candidate = true; candidate.name = "possible_old_return";
    f.tab->callStack_.push_back(candidate);
    f.tab->callStackScanRequested_ = true;
    const auto inferred = f.tab->copyBacktrace(paused);
    CHECK(inferred.find("stack candidate") != std::string::npos);
    CHECK(inferred.find("not an unwound caller chain") != std::string::npos);
    CHECK(!f.tab->callStackReal_);
    paused = beforeThread;
    ++paused.stackRevision;
    paint();

    char captureDirectory[MAX_PATH]{};
    const bool capture = GetEnvironmentVariableA("DS_BACKTRACE_CAPTURE_DIR", captureDirectory, MAX_PATH) != 0;
    const auto priorTheme = theme::CurrentTheme();
    for (auto palette : {theme::ThemeId::Midnight, theme::ThemeId::Light}) {
        theme::ApplyTheme(palette);
        for (bool compact : {false, true}) {
            size = compact ? ImVec2(620, 290) : ImVec2(1100, 390);
            f.tab->callStackStatus_.clear();
            paint(); paint();
            CHECK(visibleText.find("read_configuration") != std::string::npos);
            if (capture) {
                std::filesystem::create_directories(captureDirectory);
                const std::string label = std::string("backtrace-") +
                    (palette == theme::ThemeId::Light ? "light" : "midnight") +
                    (compact ? "-compact.bmp" : "-desktop.bmp");
                std::string error;
                const bool ok = ds::test::captureUiFrame(std::filesystem::path(captureDirectory) / label, &error);
                if (!ok) std::printf("Backtrace capture: %s\n", error.c_str());
                CHECK(ok);
            }
        }
    }
    theme::ApplyTheme(priorTheme);
    paused.state = DbgState::Running;
    paint();
    CHECK(f.tab->callStack_.empty());
    CHECK(visibleText.find("Backtrace is unavailable") != std::string::npos);
    paused = {};
    paint();
    CHECK(f.tab->callStack_.empty());
    CHECK(visibleText.find("No backtrace") != std::string::npos);

    f.tab->mainView_ = 7; // keep the full-shell handoff decoder-light
    f.tab->lowerDockCollapsed_ = true;
    f.tab->lowerAdvancedMode_ = true;
    f.ctx.requestedBacktrace = true;
    for (int i = 0; i < 3; ++i) frame([&] { f.tab->render(f.ctx); }, "Backtrace drawer handoff");
    CHECK(!f.ctx.requestedBacktrace);
    CHECK(!f.tab->lowerDockCollapsed_ && !f.tab->lowerAdvancedMode_);
    CHECK(!f.tab->focusCallStackTab_);
    CHECK(f.tab->mainView_ == 7);
    CHECK(!f.ctx.debug.snapshot().attached());
    CHECK(!f.ctx.debug.lifecycleSnapshot().busy);
    f.tab->frameSnap_ = &f.detached;
}
