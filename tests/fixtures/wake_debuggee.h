#pragma once
#include <windows.h>
static int wakeDebuggeeMain() {
    const char* names[]={"DS_X64_WAKE_READY","DS_X64_WAKE_TRIGGER","DS_X64_WAKE_HANDLED","DS_X64_WAKE_RELEASE"};
    HANDLE events[4]{};
    for(size_t i=0;i<4;++i) {
        char name[256]{};
        if(GetEnvironmentVariableA(names[i],name,sizeof(name)))
            events[i]=OpenEventA(EVENT_MODIFY_STATE|SYNCHRONIZE,FALSE,name);
        if(!events[i]) { for(HANDLE event:events) if(event) CloseHandle(event); return 31; }
    }
    SetEvent(events[0]);
    unsigned trapped=0;
    for(unsigned attempt=0;attempt<3;++attempt) if(WaitForSingleObject(events[1],30000)==WAIT_OBJECT_0) {
        ResetEvent(events[1]);
        // Same native DbgBreakPoint export as an injected wake, but this is the
        // original program thread. Address equality alone must not consume it.
        __try { DebugBreak(); }
        __except(GetExceptionCode()==EXCEPTION_BREAKPOINT?EXCEPTION_EXECUTE_HANDLER:EXCEPTION_CONTINUE_SEARCH) {
            ++trapped; SetEvent(events[2]);
        }
    }
    const bool released=WaitForSingleObject(events[3],30000)==WAIT_OBJECT_0;
    for(HANDLE event:events) CloseHandle(event);
    return trapped==3&&released?0:32;
}

