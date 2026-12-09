#include "BinaryViewTab.h"
#include "../Ui/Theme.h"
#include "../Ui/Widgets.h"
#include "../Ui/Fonts.h"
#include "imgui.h"
#include <algorithm>
#include <charconv>
#include <cstdio>
#include <cstring>

namespace ds {
struct BinaryViewTab::StackReaderContext {
    BinaryViewTab& tab; AppContext& context; const NativeStackScope& scope;
    NativeStackObservation::Reader reader() {
        return {this, [](void* raw,bool full) { const auto& self=*static_cast<StackReaderContext*>(raw);
            return self.tab.currentStackObservation(self.context,self.scope,full); },
            [](void* raw,RuntimeVA address,void* bytes,size_t count) {const auto& self=*static_cast<StackReaderContext*>(raw);
                const auto target=self.scope.owner.thread.target;
                if (!bytes && count) return size_t{0};
                return self.context.debug.readMemoryMasked(target, address,
                    std::span<uint8_t>{reinterpret_cast<uint8_t*>(bytes), count});}};
    }
};
std::optional<NativeStackScope> BinaryViewTab::stackObservationScope(AppContext& ctx,const DbgSnapshot& snap) {
    stackObservations_.beginFrame(static_cast<uint64_t>(ImGui::GetFrameCount()));
    if(!documentMatches(ctx)){stackObservations_.reset();return {};}
    const auto inspection=liveInspectionScope(ctx,snap);
    if(!inspection){stackObservations_.reset();return {};}
    DebugThreadIdentity thread;
    for(const auto& candidate:snap.threads)if(candidate.tid==inspection->owner.pause.tid){thread=candidate.identity(inspection->owner.pause.target);break;}
    if(!stackObservations_.observe({*inspection,thread}))return {};
    return stackObservations_.scope();
}
bool BinaryViewTab::currentStackObservation(AppContext& ctx,const NativeStackScope& scope,bool full) {
    if(!frameSnap_ || !stackObservations_.owns(scope) || !liveTextInspection_.owns(scope.owner.inspection) ||
       !(liveInspectionOwner(ctx,*frameSnap_)==scope.owner.inspection.owner))return false;
    const auto& owner=scope.owner.inspection.owner;
    const auto memory=ctx.debug.memoryObservationForPause(owner.pause);
    if(!memory.valid||memory.pending||memory.revision!=owner.memoryObservationRevision)return false;
    if(!full)return true;
    PausedRegisterSnapshot observed;
    return ctx.debug.readPausedRegistersForPause(owner.pause,observed) && observed.thread==scope.owner.thread &&
        observed.thread.valid() && observed.pause==owner.pause && observed.is32==owner.is32 && observed.regs==owner.registers &&
        observed.memoryObservationRevision==owner.memoryObservationRevision && !observed.memoryMutationPending &&
        liveTextInspection_.owns(scope.owner.inspection) && liveInspectionOwner(ctx,*frameSnap_)==owner;
}
NativeStackValue BinaryViewTab::stackValueForRow(AppContext& ctx,const NativeStackScope& scope,size_t row) {
    StackReaderContext reader{*this,ctx,scope};return stackObservations_.value(scope,row,reader.reader());
}
bool BinaryViewTab::followStackRow(AppContext& ctx,const NativeStackScope& scope,size_t row) {
    StackReaderContext reader{*this,ctx,scope};const auto action=stackObservations_.prepareAction(scope,row,reader.reader());
    return action && liveNavigate(RuntimeVA{action->original},scope.owner.thread.target);
}
bool BinaryViewTab::beginStackEdit(AppContext& ctx,const NativeStackScope& scope,size_t row) {
    if(stackWrite_){stackWriteStatus_="A stack write is still pending verification or recovery.";return false;}
    StackReaderContext reader{*this,ctx,scope};auto action=stackObservations_.prepareAction(scope,row,reader.reader());
    if(!action){stackEdit_.reset();return false;}
    stackEdit_=std::move(action);++stackEditAttempt_;stackEditFocus_=true;stackWriteStatus_.clear();
    std::snprintf(stackEditBuf_,sizeof(stackEditBuf_),"%llX",static_cast<unsigned long long>(stackEdit_->original));return true;
}
bool BinaryViewTab::validateStackAction(AppContext& ctx,const NativeStackAction& action) {
    StackReaderContext reader{*this,ctx,action.scope};return stackObservations_.validateAction(action,reader.reader());
}
void BinaryViewTab::renderInlineStack(AppContext& ctx,const DbgSnapshot& snap) {
    const auto scope=stackObservationScope(ctx,snap);
    if(!scope){ImGui::TextDisabled("Current stack ownership is unavailable.");return;}
    const bool is32=scope->owner.inspection.owner.is32;
    ui::PushMono();ImGuiListClipper clipper;const float rowHeight=ImGui::GetFrameHeightWithSpacing();clipper.Begin(24,rowHeight);
    if(stackEdit_&&stackObservations_.owns(stackEdit_->scope)&&stackEdit_->row<24)
        clipper.IncludeItemByIndex(static_cast<int>(stackEdit_->row));
    while(clipper.Step())for(int i=clipper.DisplayStart;i<clipper.DisplayEnd;++i){
        const float top=ImGui::GetCursorPosY();const auto value=stackValueForRow(ctx,*scope,i);ImGui::PushID(i);
        if(!value.address){ImGui::TextDisabled("Stack address is out of range.");}
        else if(stackEdit_ && stackEdit_->address==*value.address && stackObservations_.owns(stackEdit_->scope)){
            ImGui::Text("0x%llX:",static_cast<unsigned long long>(value.address->value()));ImGui::SameLine();
            const float editorWidth=std::max(150.0f*theme::UiScale(),
                ImGui::CalcTextSize(is32?"FFFFFFFF":"FFFFFFFFFFFFFFFF").x+2.0f*ImGui::GetStyle().FramePadding.x+1.0f);
            ImGui::SetNextItemWidth(editorWidth);
            if(stackEditFocus_){ImGui::SetKeyboardFocusHere();stackEditFocus_=false;}
            if(ImGui::InputText("##se",stackEditBuf_,sizeof(stackEditBuf_),ImGuiInputTextFlags_EnterReturnsTrue|ImGuiInputTextFlags_CharsHexadecimal))
                (void)submitStackEdit(ctx,snap);
            else if(ImGui::IsItemDeactivated())stackEdit_.reset();
        } else if(value.known()){
            char label[64];std::snprintf(label,sizeof(label),is32?"0x%llX:  0x%08llX":"0x%llX:  0x%016llX",
                static_cast<unsigned long long>(value.address->value()),static_cast<unsigned long long>(value.value));
            ImGui::Selectable(label,false,0,ImVec2(0,ImGui::GetFrameHeight()));
            if(ImGui::IsItemHovered()&&ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left))(void)beginStackEdit(ctx,*scope,i);
            if(const auto hint=inspectLiveText(ctx,snap,LiveInspectionTextKind::Pointer,RuntimeVA{value.value});hint&&!hint->empty()){
                ImGui::SameLine(0,8);ImGui::TextColored(theme::col::muted(),"%.*s",static_cast<int>(std::min(size_t{40},hint->size())),hint->data());}
        } else {ImGui::TextDisabled("0x%llX:  %s",static_cast<unsigned long long>(value.address->value()),
            value.state==NativeStackState::Deferred?"deferred":"????");}
        ImGui::PopID();ImGui::SetCursorPosY(top+rowHeight);
    }
    ui::PopMono();if(*stackObservations_.diagnostic())ImGui::TextDisabled("%s",stackObservations_.diagnostic());
    else ImGui::Dummy(ImVec2(0.0f,0.0f)); // ImGui 1.92: an item must follow the last row's SetCursorPosY().
}

// Both stack surfaces consume the same bounded, exactly-owned slot records.
// When detached or unpaused, render the static FunctionStackFrameLayout for the enclosing FILE function.
void BinaryViewTab::renderStackTab(AppContext& ctx) {
    const DbgSnapshot& snap=*frameSnap_;
    const auto scope=stackObservationScope(ctx,snap);
    if(!scope){
        const BinaryFile& bin = ctx.staticBinary();
        IDisassembler* dis = ctx.staticDisassembler();
        const bool fileCursorValid = cursorLive_ ? staticCursorValid_ : cursorValid_;
        const uint64_t fileCursorVA = cursorLive_ ? staticCursorVA_ : cursorVA_;
        const Func* fn = (bin.loaded() && dis && fileCursorValid) ? funcContaining(fileCursorVA) : nullptr;
        const uint64_t fnVA = fn ? fn->address : fileCursorVA;
        if (!bin.loaded() || !dis || !fileCursorValid ||
            (ctx.staticArch() != Arch::X86 && ctx.staticArch() != Arch::X64)) {
            ImGui::TextDisabled("Current paused registers and thread ownership are required to inspect live stack memory.");
            return;
        }
        const FunctionStackFrameLayout frame = AnalyzeFunctionStackFrameFromBinary(bin, *dis, fnVA, 256);
        ImGui::TextDisabled("Static Stack Frame (FILE 0x%llX)  |  Total %u B  |  Locals %u B  |  Pushes %u B%s%s%s",
            static_cast<unsigned long long>(fnVA),
            frame.totalFrameBytes, frame.localAllocationBytes, frame.pushedRegisterBytes,
            frame.usesFramePointer ? "  |  RBP-framed" : "  |  RSP-framed",
            frame.hasShadowSpace ? "  |  Win64 shadow" : "",
            frame.hasStackCanary ? "  |  GS canary" : "");
        ImGui::Separator();
        if (frame.slots.empty()) {
            ImGui::TextDisabled("No stack slots or prologue allocations detected in this function.");
            return;
        }
        ui::PushMono();
        const float scale = theme::UiScale();
        if (ui::BeginDataTable("static_stack_tbl", 6,
                ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_Resizable)) {
            ImGui::TableSetupColumn("Entry RSP Offset", ImGuiTableColumnFlags_WidthFixed, 125.0f * scale);
            ImGui::TableSetupColumn("Size", ImGuiTableColumnFlags_WidthFixed, 56.0f * scale);
            ImGui::TableSetupColumn("Role", ImGuiTableColumnFlags_WidthFixed, 118.0f * scale);
            ImGui::TableSetupColumn("Slot / Register", ImGuiTableColumnFlags_WidthFixed, 150.0f * scale);
            ImGui::TableSetupColumn("Type / R:W", ImGuiTableColumnFlags_WidthFixed, 130.0f * scale);
            ImGui::TableSetupColumn("First Access");
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableHeadersRow();
            for (size_t i = 0; i < frame.slots.size(); ++i) {
                const auto& s = frame.slots[i];
                ImGui::TableNextRow();
                ImGui::PushID(static_cast<int>(i));
                ImGui::TableSetColumnIndex(0);
                if (s.frameOffset >= 0) ImGui::Text("+0x%llX", static_cast<unsigned long long>(s.frameOffset));
                else ImGui::Text("-0x%llX", static_cast<unsigned long long>(-s.frameOffset));
                ImGui::TableSetColumnIndex(1);
                ImGui::TextDisabled("%u B", s.sizeBytes);
                ImGui::TableSetColumnIndex(2);
                const char* roleName = s.role == StackSlotRole::ReturnAddress ? "Return Addr"
                    : s.role == StackSlotRole::SavedRegister ? "Saved Reg"
                    : s.role == StackSlotRole::ShadowSpace ? "Shadow Space"
                    : s.role == StackSlotRole::StackCanary ? "Stack Canary"
                    : s.role == StackSlotRole::IncomingArg ? "Stack Arg" : "Local";
                ImGui::TextColored(s.role == StackSlotRole::StackCanary ? theme::col::warn()
                    : s.role == StackSlotRole::LocalVariable ? theme::col::accent() : theme::col::muted(),
                    "%s", roleName);
                ImGui::TableSetColumnIndex(3);
                ImGui::TextUnformatted(s.name.c_str());
                ImGui::TableSetColumnIndex(4);
                ImGui::TextDisabled("%s (%uR/%uW)", s.typeHint.c_str(), s.readCount, s.writeCount);
                ImGui::TableSetColumnIndex(5);
                if (s.firstAccessVA) {
                    char vaBuf[24];
                    std::snprintf(vaBuf, sizeof(vaBuf), "0x%llX", static_cast<unsigned long long>(s.firstAccessVA));
                    if (ImGui::Selectable(vaBuf)) gotoStatic(ctx, ImageVA{s.firstAccessVA});
                } else {
                    ImGui::TextDisabled("prologue");
                }
                ImGui::PopID();
            }
            ui::EndDataTable();
        }
        ui::PopMono();
        return;
    }
    const auto& r=scope->owner.inspection.owner.registers;const bool is32=scope->owner.inspection.owner.is32;const int slot=is32?4:8;
    computeCallStack(ctx,snap);
    ImGui::TextDisabled("TID %u   %s 0x%llX   %s 0x%llX",scope->owner.thread.tid,is32?"ESP":"RSP",
        static_cast<unsigned long long>(r.rsp),is32?"EBP":"RBP",static_cast<unsigned long long>(r.rbp));
    ImGui::SameLine();ImGui::SetNextItemWidth(140);ImGui::SliderInt("rows",&stackRows_,8,128);ImGui::Separator();
    ui::PushMono();
    if(ui::BeginDataTable("stacktbl",4,ImGuiTableFlags_RowBg|ImGuiTableFlags_ScrollY|ImGuiTableFlags_BordersInnerV|ImGuiTableFlags_Resizable)){
        ImGui::TableSetupColumn("Address",ImGuiTableColumnFlags_WidthFixed,140*theme::UiScale());
        ImGui::TableSetupColumn("Offset",ImGuiTableColumnFlags_WidthFixed,96*theme::UiScale());
        ImGui::TableSetupColumn("Value",ImGuiTableColumnFlags_WidthFixed,156*theme::UiScale());ImGui::TableSetupColumn("Resolves to");
        ImGui::TableSetupScrollFreeze(0,1);ImGui::TableHeadersRow();ImGuiListClipper clipper;clipper.Begin(std::clamp(stackRows_,8,128));
        while(clipper.Step())for(int i=clipper.DisplayStart;i<clipper.DisplayEnd;++i){
            const auto value=stackValueForRow(ctx,*scope,i);ImGui::TableNextRow();ImGui::PushID(i);
            const bool isRbp=value.address&&value.address->value()==r.rbp;
            bool isFrame=false;if(value.address&&BacktraceStopMatches(callStackStop_,snap))for(const auto& f:callStack_)if(f.frameSp&&f.frameSp==value.address->value()){isFrame=true;break;}
            if(isRbp||isFrame){auto color=isRbp?theme::col::warn():theme::col::accent();color.w=0.12f;ImGui::TableSetBgColor(ImGuiTableBgTarget_RowBg0,ImGui::GetColorU32(color));}
            ImGui::TableSetColumnIndex(0);if(value.address)ImGui::TextColored(theme::col::muted(),"0x%llX",static_cast<unsigned long long>(value.address->value()));else ImGui::TextDisabled("out of range");
            ImGui::TableSetColumnIndex(1);ImGui::TextDisabled("%s+0x%X%s",is32?"esp":"rsp",i*slot,isRbp?(is32?" ebp":" rbp"):"");
            ImGui::TableSetColumnIndex(2);
            if(value.known())ImGui::Text(is32?"0x%08llX":"0x%016llX",static_cast<unsigned long long>(value.value));
            else ImGui::TextDisabled(value.state==NativeStackState::Deferred?"deferred":is32?"????????":"????????????????");
            ImGui::TableSetColumnIndex(3);
            if(value.known()){
                if(ImGui::SmallButton("follow"))(void)followStackRow(ctx,*scope,i);
                if(const auto hint=inspectLiveText(ctx,snap,LiveInspectionTextKind::Pointer,RuntimeVA{value.value});hint&&!hint->empty()){
                    ImGui::SameLine();ImGui::TextColored(theme::col::accent(),"%.*s",static_cast<int>(hint->size()),hint->data());}
            }
            ImGui::PopID();
        }
        ui::EndDataTable();
    }
    ui::PopMono();ImGui::TextDisabled("Yellow = RBP slot; blue = a call frame. 'follow' jumps the live view to that value.");
    if(*stackObservations_.diagnostic())ImGui::TextDisabled("%s",stackObservations_.diagnostic());
}
} // namespace ds
