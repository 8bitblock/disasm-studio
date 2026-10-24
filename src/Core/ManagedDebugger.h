#pragma once
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace ds {
enum class ManagedState { Detached, Starting, Running, Paused, Stopping, Ended, Error };
struct ManagedSourceBreakpoints { std::string path; std::vector<int> lines; };
struct ManagedConfig {
    std::string adapterPath, program, cwd;
    std::vector<std::string> args;
    uint32_t processId = 0;
    bool stopAtEntry = true;
    std::vector<ManagedSourceBreakpoints> breakpoints;
};
struct ManagedThread { int id = 0; std::string name; };
struct ManagedFrame {
    int id = 0, line = 0, column = 0, sourceReference = 0;
    std::string name, sourcePath;
};
struct ManagedScope { std::string name; int variablesReference = 0; bool expensive = false; };
struct ManagedVariable { std::string name, value, type; int variablesReference = 0; };
struct ManagedBreakpoint { int id = 0, line = 0; bool verified = false; std::string path, message; };
struct ManagedSnapshot {
    ManagedState state = ManagedState::Detached;
    uint64_t session = 0, stopEpoch = 0;
    uint32_t processId = 0;
    bool attachedSession = false, supportsConfigurationDone = false;
    int stoppedThreadId = 0, selectedThreadId = 0, selectedFrameId = 0, variablesReference = 0;
    std::string status = "Detached", error, inspectionError, adapterPath, program;
    std::vector<ManagedThread> threads;
    std::vector<ManagedFrame> frames;
    std::vector<ManagedScope> scopes;
    std::vector<ManagedVariable> variables;
    std::vector<ManagedBreakpoint> breakpoints;
    std::vector<std::string> output;
    std::string sourcePath, sourceContent;
    bool sourceTruncated = false;
    uint64_t droppedCommands = 0, droppedOutput = 0;
};

// Windows / CoreCLR only. One worker owns the adapter process and replies, a
// bounded cancellable writer owns its stdin. UI calls only enqueue commands and
// copy an immutable snapshot pointer. No evaluation or scripting endpoint.
// netcoredbg cannot detach its launched children: disconnect(false) reports the
// limitation and keeps that session active. Destruction ends a launched target;
// an attached target is always disconnected with terminateDebuggee=false.
class ManagedDebugger {
public:
    ManagedDebugger();
    ~ManagedDebugger();
    ManagedDebugger(const ManagedDebugger&) = delete;
    ManagedDebugger& operator=(const ManagedDebugger&) = delete;
    std::shared_ptr<const ManagedSnapshot> snapshot() const;
    bool launch(const ManagedConfig& config);
    bool attach(const ManagedConfig& config);
    bool disconnect(uint64_t session, bool terminateDebuggee = false);
    bool pause(uint64_t session, int threadId = 0);
    bool resume(uint64_t session, uint64_t stopEpoch, int threadId);
    bool stepInto(uint64_t session, uint64_t stopEpoch, int threadId);
    bool stepOver(uint64_t session, uint64_t stopEpoch, int threadId);
    bool stepOut(uint64_t session, uint64_t stopEpoch, int threadId);
    bool threads(uint64_t session);
    bool stackTrace(uint64_t session, uint64_t stopEpoch, int threadId);
    bool scopes(uint64_t session, uint64_t stopEpoch, int frameId);
    bool variables(uint64_t session, uint64_t stopEpoch, int variablesReference);
    bool source(uint64_t session, uint64_t stopEpoch, const std::string& path, int sourceReference);
    // Replaces the complete line list for this path. Empty removes its breakpoints.
    bool setBreakpoints(uint64_t session, const std::string& path, const std::vector<int>& lines);
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}
