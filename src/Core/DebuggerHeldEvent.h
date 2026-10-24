#pragma once
#include "DebuggerCommand.h"
#include <optional>

namespace ds::debugger_detail {
// Local to the sole WaitForDebugEvent owner. A thread ID is native event
// routing, not a reusable thread capability; sequence + session distinguish
// every returned event, including repeated IDs and repeated exception codes.
struct HeldDebugEventIdentity {
    DebugSessionAuthority session;
    uint64_t sequence=0;
    uint32_t processId=0,threadId=0,kind=0;
    bool valid() const noexcept {return session.valid() && sequence && processId && threadId && kind;}
    bool operator==(const HeldDebugEventIdentity&) const noexcept=default;
};
enum class HeldDebugEventPhase { Vacant, Held, CleanupHeld, CleanupPrepared, ReleaseInFlight, ReleaseFailed, Retired };
enum class HeldDebugDisposition { Handled, NotHandled };
enum class HeldDebugReleasePurpose { Execution, Drain, TargetTerminating, VerifiedCleanup };
enum class HeldDebugReleaseEvidence { None, Continued, DebugObjectReleased, OriginalProcessExited };
struct HeldDebugReleaseTicket {
    HeldDebugEventIdentity owner;
    uint64_t attempt=0;
    HeldDebugDisposition disposition=HeldDebugDisposition::Handled;
    HeldDebugReleasePurpose purpose=HeldDebugReleasePurpose::Execution;
    bool operator==(const HeldDebugReleaseTicket&) const noexcept=default;
};
class HeldDebugEvent {
public:
    HeldDebugEvent()=default;
    HeldDebugEvent(const HeldDebugEvent&)=delete;
    HeldDebugEvent& operator=(const HeldDebugEvent&)=delete;
    bool canAcquire() const noexcept {return phase_==HeldDebugEventPhase::Vacant && sequence_!=UINT64_MAX;}
    bool acquire(DebugSessionAuthority session,uint32_t process,uint32_t thread,uint32_t kind) noexcept {
        if(!canAcquire() || !session.valid() || !process || !thread || !kind)return false;
        owner_={session,++sequence_,process,thread,kind};phase_=HeldDebugEventPhase::Held;
        disposition_=HeldDebugDisposition::Handled;evidence_=HeldDebugReleaseEvidence::None;return true;
    }
    bool owned() const noexcept {return phase_!=HeldDebugEventPhase::Vacant && phase_!=HeldDebugEventPhase::Retired;}
    bool cleanupHeld() const noexcept {
        return phase_==HeldDebugEventPhase::CleanupHeld || phase_==HeldDebugEventPhase::CleanupPrepared || phase_==HeldDebugEventPhase::ReleaseFailed;
    }
    bool setDisposition(HeldDebugDisposition disposition) noexcept {
        if(phase_!=HeldDebugEventPhase::Held || !valid(disposition))return false;
        disposition_=disposition;return true;
    }
    bool retainForCleanup() noexcept {return retainForCleanup(disposition_);}
    bool retainForCleanup(HeldDebugDisposition disposition) noexcept {
        if(!owned() || phase_==HeldDebugEventPhase::ReleaseInFlight || !valid(disposition))return false;
        disposition_=disposition;
        if(phase_!=HeldDebugEventPhase::ReleaseFailed && phase_!=HeldDebugEventPhase::CleanupPrepared)phase_=HeldDebugEventPhase::CleanupHeld;
        return true;
    }
    bool preparedForRelease() noexcept {
        if(!cleanupHeld())return false;phase_=HeldDebugEventPhase::CleanupPrepared;return true;
    }
    std::optional<HeldDebugReleaseTicket> beginRelease(HeldDebugDisposition disposition,HeldDebugReleasePurpose purpose) noexcept {
        if(!owned() || phase_==HeldDebugEventPhase::ReleaseInFlight || releaseAttempt_==UINT64_MAX || !valid(disposition) || !valid(purpose) ||
           (purpose==HeldDebugReleasePurpose::VerifiedCleanup && phase_!=HeldDebugEventPhase::CleanupPrepared) ||
           (purpose==HeldDebugReleasePurpose::Execution && phase_!=HeldDebugEventPhase::Held))return {};
        disposition_=disposition;inFlight_=HeldDebugReleaseTicket{owner_,++releaseAttempt_,disposition,purpose};
        phase_=HeldDebugEventPhase::ReleaseInFlight;return inFlight_;
    }
    bool finishRelease(const HeldDebugReleaseTicket& ticket,bool nativeSucceeded) noexcept {
        if(phase_!=HeldDebugEventPhase::ReleaseInFlight || !inFlight_ || ticket!=*inFlight_)return false;
        inFlight_.reset();phase_=nativeSucceeded?HeldDebugEventPhase::Vacant:HeldDebugEventPhase::ReleaseFailed;
        if(nativeSucceeded)evidence_=HeldDebugReleaseEvidence::Continued;return true;
    }
    // Called only after the original native debug object release or original
    // process exit is proved. Neither boundary pretends ContinueDebugEvent ran.
    bool retire(HeldDebugReleaseEvidence evidence) noexcept {
        if(phase_==HeldDebugEventPhase::ReleaseInFlight || phase_==HeldDebugEventPhase::Retired ||
           (evidence!=HeldDebugReleaseEvidence::DebugObjectReleased && evidence!=HeldDebugReleaseEvidence::OriginalProcessExited))return false;
        phase_=HeldDebugEventPhase::Retired;evidence_=evidence;return true;
    }
    HeldDebugEventPhase phase() const noexcept {return phase_;}
    HeldDebugDisposition disposition() const noexcept {return disposition_;}
    HeldDebugReleaseEvidence releaseEvidence() const noexcept {return evidence_;}
    const HeldDebugEventIdentity& identity() const noexcept {return owner_;}
private:
    static bool valid(HeldDebugDisposition value) noexcept {
        return value==HeldDebugDisposition::Handled || value==HeldDebugDisposition::NotHandled;
    }
    static bool valid(HeldDebugReleasePurpose value) noexcept {
        return value==HeldDebugReleasePurpose::Execution || value==HeldDebugReleasePurpose::Drain ||
            value==HeldDebugReleasePurpose::TargetTerminating || value==HeldDebugReleasePurpose::VerifiedCleanup;
    }
    HeldDebugEventIdentity owner_;
    uint64_t sequence_=0,releaseAttempt_=0;
    HeldDebugEventPhase phase_=HeldDebugEventPhase::Vacant;
    HeldDebugDisposition disposition_=HeldDebugDisposition::Handled;
    HeldDebugReleaseEvidence evidence_=HeldDebugReleaseEvidence::None;
    std::optional<HeldDebugReleaseTicket> inFlight_;
};
} // namespace ds::debugger_detail
