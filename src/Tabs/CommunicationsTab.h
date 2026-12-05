#pragma once
#include "ITab.h"
#include "ConnectionsTab.h"
#include "../Core/JdwpClient.h"
#include "../Core/JvmAttach.h"
#include "../Core/JvmClass.h"
#include "../Core/ProcessManager.h"
#include "../Disasm/IDisassembler.h"
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace ds {

// Communications tab: native-process side. Real Win32 process enumeration and
// attach (debug API), module listing for the selected process, the
// connections/channels model used to talk to external agents/drivers, and the
// Java debug (JDWP) console for bytecode-level JVM debugging.
class CommunicationsTab final : public ITab {
    friend struct CommunicationsUiFixtureAccess;
public:
    CommunicationsTab();
    ~CommunicationsTab() override;

    const char* name() const override { return "Communications"; }
    void render(AppContext& ctx) override;

private:
    void refreshProcesses();
    void pumpProcesses();
    void renderProcesses(AppContext& ctx);
    void renderModules(AppContext& ctx);
    void renderConnections(AppContext& ctx);
    void renderJdwp(AppContext& ctx);         // Java debug (JDWP) console
    void renderManaged(AppContext& ctx);      // .NET / C# source debugger
    void renderJdwpConsole(AppContext& ctx, const JdwpSnapshot& snap);
    void renderGameMaker(AppContext& ctx);
    void renderGameMakerSession(AppContext& ctx, const DbgSnapshot& native,
                                const GameMakerSessionSnapshot& session);
    void loadJdwpMethod(AppContext& ctx, uint64_t classID, uint64_t methodID,
                        const std::string& label);

    struct Conn {
        std::string local;
        std::string remote;
        std::string protocol; // TCP / UDP
        std::string family;   // IPv4 / IPv6
        std::string state;
        bool        ipv6 = false;
    };

    struct ConnJob { uint64_t epoch = 0; uint32_t pid = 0; };
    struct ConnResult {
        uint64_t epoch = 0;
        uint32_t pid = 0;
        std::vector<Conn> connections;
        std::string status;
    };
    static ConnResult collectConnections(const ConnJob& job);
    void requestConnectionRefresh(uint32_t pid);
    void pumpConnectionRefresh();
    void connectionWorkerLoop(std::stop_token stop);

    ProcessManager           pm_;
    ProcessCatalog           processCatalog_;
    std::string              processStatus_;
    std::vector<ProcessInfo> procs_;
    std::vector<ModuleInfo>  mods_;
    bool                     enumerated_ = false;
    int                      selProc_    = -1;
    uint32_t                 modsForPid_ = 0;
    std::string              status_;

    std::vector<Conn>        conns_;          // live per-process connections
    uint32_t                 connsForPid_ = 0;
    uint32_t                 connsRequestedPid_ = 0;
    std::string              connStatus_;     // empty on a complete 4-table refresh
    double                   connNextRefresh_ = 0.0;
    bool                     connAutoRefresh_ = true;
    bool                     connShowV4_ = true;
    bool                     connShowV6_ = true;
    bool                     connShowTcp_ = true;
    bool                     connShowUdp_ = true;
    char                     connFilter_[96] = "";
    char filter_[160] = "";

    // Communications is the single home for process attach, system-wide network
    // activity, and JVM/JDWP work.  Keeping these as internal workspaces matches
    // the fixed nine-section shell and avoids spending permanent top-level
    // navigation on a second communications surface.
    int                      workspaceView_ = 0; // 0 native, 1 network, 2 Java/JDWP, 3 GameMaker, 4 .NET/C#
    float                    processPaneWidth_ = 0.0f;
    std::string              gmlStatus_;
    bool                     gmlAllowUnverified_ = false; // explicit opt-in for a discovered adapter
    ConnectionsTab           systemConnections_;

    // IP Helper table enumeration can allocate/touch tens of MiB and is never
    // allowed to execute from render(). The worker owns each query/result;
    // epochs reject a response for a process the user has already left.
    std::mutex               connWorkerMutex_;
    std::condition_variable  connWorkerCv_;
    std::optional<ConnJob>   pendingConnJob_;
    std::optional<ConnResult> readyConnResult_;
    std::atomic<uint64_t>    desiredConnEpoch_{0};
    std::atomic<bool>        connRefreshRunning_{false};
    std::jthread             connWorker_;

    // ---- Java debug (JDWP) console state ----
    char        jdwpHost_[64]        = "127.0.0.1";
    int         jdwpPort_            = 5005;
    std::string jdwpStatus_;                       // last attach/RPC error, empty = fine
    // dynamic-attach (inject) path: VM flavor/bitness of the selected process, cached by pid
    uint32_t    jdwpInjectPid_  = 0;
    JvmInfo     jdwpInjectInfo_;                    // flavor None until a JVM process is selected
    double      jdwpInjectNextPoll_ = 0.0;          // re-InspectJvm() deadline while no VM seen yet
                                                    // (an EXE launcher loads jvm.dll after startup)
    bool        jdwpSuspendOnAttach_ = true;        // freeze all VM threads right after connecting
                                                    // (so an EXE-launcher's Java main logic can be
                                                    // breakpointed before it runs on)
    char        jdwpClassFilter_[64] = "";
    char        jdwpProcessFilter_[96] = "";
    uint64_t    jdwpSelClass_  = 0;                // selected class typeID
    std::string jdwpSelClassName_;
    std::vector<JdwpMethodRow> jdwpMethods_;       // methods of the selected class
    std::vector<Instruction>   jdwpInsns_;         // disassembled live bytecode (VA == bci)
    uint64_t    jdwpInsnsClass_ = 0, jdwpInsnsMethod_ = 0;   // what jdwpInsns_ shows
    std::string jdwpInsnsLabel_;                   // "Bar.main" header for the listing
    std::shared_ptr<JvmClassFile> jdwpCp_;         // per-class constant pool (symbolication)
    uint64_t    jdwpCpClass_ = 0;
    // last stop already reacted to (auto-follow + scroll happen once per stop)
    uint64_t    jdwpSeenStopClass_ = 0, jdwpSeenStopMethod_ = 0, jdwpSeenStopBci_ = ~0ull;
    bool        jdwpScrollToStop_ = false;
    int         jdwpCompactView_ = 1;           // Browse / Bytecode / Session
    int         jdwpSessionView_ = 0;           // Threads / Call stack / Breakpoints / Log
    float       jdwpBrowseWidth_ = 0.0f;
    float       jdwpSessionHeight_ = 0.0f;
    float       jdwpBrowseRatio_ = 0.27f;
    float       jdwpSessionRatio_ = 0.28f;
    // class-filter result cache (rebuilt when the list or the filter changes)
    std::shared_ptr<const std::vector<JdwpClassRow>> jdwpClassesRef_;
    std::string jdwpFilterCache_ = "\x01";         // never matches a real filter initially
    std::vector<int> jdwpFiltered_;                // indices into *jdwpClassesRef_

    // Managed source debugging stays inside Communications. Adapter work,
    // source reads and protocol traffic belong to ManagedDebugger's worker.
    struct ManagedBreakpointDraft {
        std::string path;
        std::vector<int> lines;
    };
    char managedAdapterPath_[2048] = "";
    char managedProgram_[2048] = "";
    char managedCwd_[2048] = "";
    char managedArgs_[8192] = "";
    char managedBreakpointPath_[2048] = "";
    int managedPid_ = 0;
    int managedBreakpointLine_ = 1;
    bool managedAttachMode_ = false;
    bool managedStopAtEntry_ = true;
    bool managedHadActiveSession_ = false;
    std::vector<ManagedBreakpointDraft> managedBreakpointDrafts_;
    std::string managedUiStatus_;
    uint64_t managedSeenSession_ = 0;
    uint64_t managedSeenStop_ = 0;
    int managedSelectedFrame_ = 0;
    int managedRequestedView_ = -1;
    std::vector<int> managedVariableParents_;
    std::string managedVariableLocation_;
    std::string managedSourceCache_;
    std::vector<size_t> managedSourceLineOffsets_;
    bool managedSourceScrollToLine_ = false;
};

} // namespace ds
