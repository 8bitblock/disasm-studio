// Compile the actual service in this target-free fixture so its private session
// lifetime can be authored without launching a game or adding a product API.
#include "Core/DebuggerGameMaker.cpp"
#include "gamemaker_fixture.h"
#include "fixtures/owned_task_fixture.h"
#include <cstdio>
#include <cstdlib>
#include <new>

#define CHECK(value) do { if (!(value)) { std::fprintf(stderr,"FAIL %d: %s\n",__LINE__,#value); std::abort(); } } while(false)
thread_local ptrdiff_t allocationFailure=-1;
void* operator new(size_t n){if(allocationFailure==0){allocationFailure=-1;throw std::bad_alloc{};}if(allocationFailure>0)--allocationFailure;if(void* p=std::malloc(n?n:1))return p;throw std::bad_alloc{};}
void operator delete(void* p) noexcept {std::free(p);}
void operator delete(void* p,size_t) noexcept {std::free(p);}
namespace ds::debugger_detail {
struct LifecycleTestAccess {
    static void tasks() {
        // Allocation after opening the immutable input releases its handle.
        // Keep the file in this executable's unique validation directory.
        char exe[32768]{};CHECK(GetModuleFileNameA(nullptr,exe,sizeof(exe)));
        std::string file=exe;file.resize(file.find_last_of("/\\")+1);file+="owned-preparation-input.bin";
        HANDLE output=CreateFileA(file.c_str(),GENERIC_WRITE,0,nullptr,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr);
        CHECK(output!=INVALID_HANDLE_VALUE);DWORD wrote=0;const char bytes[]="owned input bytes";
        CHECK(WriteFile(output,bytes,sizeof(bytes),&wrote,nullptr)&&wrote==sizeof(bytes));CloseHandle(output);
        std::vector<uint8_t> input;std::string fileError;bool readFailed=false;
        allocationFailure=1; // gmlWide allocates first; the read buffer follows the open
        try {(void)readBoundedFile(file,512,input,nullptr,fileError);}catch(const std::bad_alloc&){readFailed=true;}
        allocationFailure=-1;CHECK(readFailed);
        output=CreateFileA(file.c_str(),GENERIC_READ|GENERIC_WRITE,0,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
        CHECK(output!=INVALID_HANDLE_VALUE);CloseHandle(output);CHECK(DeleteFileA(file.c_str()));
        std::exception_ptr retiredFailure;
        try {throw std::runtime_error(std::string(256,'e'));}catch(...){retiredFailure=std::current_exception();}
        std::string diagnostic;allocationFailure=0;
        retainGmlPreparationFailure(diagnostic,retiredFailure);allocationFailure=-1;
        CHECK(diagnostic.empty());
        retainGmlPreparationFailure(diagnostic,retiredFailure);CHECK(diagnostic==std::string(256,'e'));
        Debugger debugger;
        const auto fixture=gmltest::BuildArchive();
        auto archive=std::make_shared<GameMakerArchive>(ParseGameMakerArchive(fixture.bytes.data(),fixture.bytes.size()));CHECK(archive->ok);
        debugger.state_=DbgState::Paused;debugger.pid_=7;debugger.sessionGeneration_=11;
        DbgModule runner;runner.base=0x1000;runner.size=0x1000;runner.loadGeneration=3;
        runner.path="missing-runner-owned-fixture.exe";runner.fileIdentity.valid=true;
        debugger.dbgModules_.push_back(runner);
        debugger.gmlSnapshot_.status="original snapshot";debugger.gmlGeneration_=31;
        const std::vector<GmlSavedBreakpoint> rows{{{99,0,0},true}};
        std::string error;
        ds::test::OwnedTaskGate refusal;
        for(int phase:{0,1}) for(bool allocation:{false,true}) {
            refusal.launchBadAlloc=allocation;
            refusal.failLaunch=phase;debugger.gmlPreparationHooks_=refusal.hooks(false);
            CHECK(!debugger.connectGameMaker(archive,"exact-data.win",99,rows,error,false));
            CHECK(!error.empty()&&(allocation||error.find("injected owned launch refusal")!=std::string::npos));
            CHECK(!debugger.gmlSession_&&!debugger.gmlRetiredPreparation_&&debugger.gmlGeneration_==31);
            CHECK(debugger.gmlSnapshot_.status=="original snapshot"&&debugger.pendingCommand_.command==Debugger::Cmd::None);
        }
        ds::test::OwnedTaskGate gate;
        debugger.gmlPreparationHooks_=gate.hooks();
        CHECK(debugger.connectGameMaker(archive,"exact-data.win",99,rows,error,false));CHECK(gate.waitEntered());
        CHECK(debugger.gmlSession_->archive==archive&&debugger.gmlSession_->hash==99&&debugger.gmlSession_->generation==32);
        debugger.disconnectGameMaker();
        CHECK(!debugger.gmlSession_&&debugger.gmlRetiredPreparation_&&debugger.gmlRetiredPreparation_->cancellation->load());
        CHECK(debugger.gmlSnapshot_.state==GameMakerSessionState::Disconnected);
        CHECK(!debugger.connectGameMaker(archive,"other-data.win",99,rows,error,false)&&error.find("retiring")!=std::string::npos);
        CHECK(debugger.gmlGeneration_==32&&debugger.gmlOwnedRanges_.empty());
        gate.release();
        const auto reap=[&] {
            const auto deadline=GetTickCount64()+5000;
            while(debugger.gmlRetiredPreparation_&&GetTickCount64()<deadline) {debugger.reapGameMakerPreparation();Sleep(1);}
            CHECK(!debugger.gmlRetiredPreparation_&&!debugger.gmlPreparationReaping_);
        };
        reap();CHECK(debugger.gmlOwnedRanges_.empty());
        debugger.pendingCommand_={};
        // An exceptional active preparation is surfaced at its original owner,
        // with no helper mapping, loading thread, or target mutation.
        ds::test::OwnedTaskGate exception;exception.released=true;exception.failWork=true;
        debugger.gmlPreparationHooks_=exception.hooks();
        CHECK(debugger.connectGameMaker(archive,"exact-data.win",99,rows,error,false));
        debugger.hProcess_=GetCurrentProcess();
        auto deadline=GetTickCount64()+5000;
        while(debugger.gmlSnapshot_.state==GameMakerSessionState::Preparing&&GetTickCount64()<deadline) {debugger.serviceGameMaker(true);Sleep(1);}
        CHECK(debugger.gmlSnapshot_.state==GameMakerSessionState::Failed);
        CHECK(debugger.gmlSnapshot_.error.find("injected owned completion failure")!=std::string::npos);
        CHECK(debugger.gmlOwnedRanges_.empty()&&!debugger.gmlSession_->loaderThread);
        debugger.hProcess_=nullptr;debugger.gmlSession_.reset();debugger.pendingCommand_={};
        // Actual allocation failure after get consumes a successful producer
        // cannot strand Preparing with an invalid future. No native action is
        // reachable before the deliberately long runner-name allocation.
        auto preparedSession=std::make_shared<GameMakerSession>();
        preparedSession->target={7,11};preparedSession->runner=runner;preparedSession->archive=archive;
        std::string longName(256,'r');GmlRunnerProfile profile;profile.name=longName;
        CHECK(preparedSession->preparation.start([&] {GmlPreparation result;result.profile=&profile;
            result.runnerIdentity=runner.fileIdentity;result.init=std::make_unique<GmlHelperInitConfig>();return result;}));
        while(!preparedSession->preparation.ready())std::this_thread::yield();
        debugger.gmlSession_=preparedSession;debugger.gmlSnapshot_={};debugger.gmlSnapshot_.state=GameMakerSessionState::Preparing;
        debugger.hProcess_=GetCurrentProcess();allocationFailure=0;
        debugger.serviceGameMaker(false);allocationFailure=-1;
        CHECK(debugger.gmlSnapshot_.state==GameMakerSessionState::Failed&&!preparedSession->preparation.valid());
        CHECK(!debugger.gmlSnapshot_.error.empty()&&debugger.gmlOwnedRanges_.empty()&&!preparedSession->loaderThread);
        debugger.hProcess_=nullptr;debugger.gmlSession_.reset();preparedSession.reset();
        // Retire under the session mutex without waiting. Closing then waits
        // outside both mutexes; another thread can acquire each while gated.
        ds::test::OwnedTaskGate closing;closing.failWork=true;
        debugger.gmlPreparationHooks_=closing.hooks();
        CHECK(debugger.connectGameMaker(archive,"closing-data.win",99,rows,error,false));CHECK(closing.waitEntered());
        const auto oldEpoch=debugger.controlEpoch_;
        CHECK(debugger.beginSessionControl()!=oldEpoch);
        CHECK(!debugger.gmlSession_&&debugger.gmlRetiredPreparation_&&debugger.gmlSnapshot_.state==GameMakerSessionState::Disconnected);
        std::atomic_bool entered=false,done=false;
        std::thread closer([&]{entered=true;debugger.reapGameMakerPreparation(true);done=true;});
        while(!entered)std::this_thread::yield();Sleep(20);CHECK(!done);
        CHECK(debugger.mtx_.try_lock());debugger.mtx_.unlock();
        CHECK(debugger.hProcMtx_.try_lock());debugger.hProcMtx_.unlock();
        closing.release();closer.join();CHECK(done&&!debugger.gmlRetiredPreparation_);
        CHECK(debugger.gmlRetiredPreparationError_.find("injected owned completion failure")!=std::string::npos);
        CHECK(debugger.gmlOwnedRanges_.empty());
        debugger.pendingCommand_={};debugger.dbgModules_.clear();debugger.state_=DbgState::Detached;debugger.pid_=0;debugger.sessionGeneration_=0;
    }
    static void run() {
        Debugger debugger;
        const auto fixture=gmltest::BuildArchive();
        auto archive=std::make_shared<GameMakerArchive>(ParseGameMakerArchive(fixture.bytes.data(),fixture.bytes.size()));CHECK(archive->ok);
        auto session=std::make_shared<GameMakerSession>();session->archive=archive;session->hash=99;session->generation=13;session->target={7,11};
        debugger.gmlSession_=session;debugger.state_=DbgState::Paused;debugger.pid_=7;debugger.sessionGeneration_=11;
        const std::vector<GmlSavedBreakpoint> rows{{{99,0,0},true}};
        std::string error;
        const auto rejected=[&](DebugTargetIdentity owner,uint64_t generation,uint64_t hash){
            error.clear();CHECK(!debugger.setGameMakerBreakpoints(owner,generation,hash,rows,error)&&!error.empty());
            CHECK(session->breakpoints.empty()&&!session->breakpointUpdate&&debugger.gmlSnapshot_.requestedBreakpoints==0&&debugger.pendingCommand_.command==Debugger::Cmd::None);
        };
        rejected({},13,99);rejected({8,11},13,99);rejected({7,12},13,99);rejected({7,11},0,99);rejected({7,11},14,99);rejected({7,11},13,100);
        debugger.state_=DbgState::Detached;rejected({7,11},13,99);debugger.state_=DbgState::Paused;
        debugger.pid_=8;rejected({7,11},13,99);debugger.pid_=7;
        debugger.cleanupOnly_=true;rejected({7,11},13,99);debugger.cleanupOnly_=false;
        // A new connection to exactly the same native process/archive still
        // cannot consume an older helper-session request.
        session->generation=14;rejected({7,11},13,99);
        bool refused=false;allocationFailure=0;
        try { (void)debugger.setGameMakerBreakpoints({7,11},14,99,rows,error); } catch(const std::bad_alloc&) {refused=true;}
        allocationFailure=-1;CHECK(refused&&session->breakpoints.empty()&&!session->breakpointUpdate&&debugger.pendingCommand_.command==Debugger::Cmd::None);
        CHECK(debugger.setGameMakerBreakpoints({7,11},14,99,rows,error));
        const std::vector<GmlCodeLocation> expected{{99,0,0}};
        CHECK(session->breakpoints==expected&&session->breakpointUpdate&&debugger.gmlSnapshot_.requestedBreakpoints==1);
        CHECK(debugger.pendingCommand_.command==Debugger::Cmd::ServiceWrites);
        // Reset authored state before the ordinary destructor; there are no
        // OS handles, native worker, helper mappings or effects in this fixture.
        debugger.pendingCommand_={};debugger.gmlSession_.reset();debugger.state_=DbgState::Detached;debugger.pid_=0;debugger.sessionGeneration_=0;
    }
};
}
int main(){ds::debugger_detail::LifecycleTestAccess::run();ds::debugger_detail::LifecycleTestAccess::tasks();std::puts("PASS exact GML connection publication: PID/native generation/helper generation/hash, allocation refusal and accepted owner");}
