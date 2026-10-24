#include "../src/Core/DapProtocol.h"
#include "../src/Core/ManagedDebugger.h"
#include <cassert>
#include <chrono>
#include <iostream>
#include <thread>

int main() {
    using namespace ds;
    const std::string body = "{\"text\":\"C# \xE2\x9C\x93\"}";
    dap::Framer f;
    std::string result;
    const auto framed = dap::Frame(body);
    for (char c : framed) {
        assert(f.append(std::string_view(&c, 1)));
        const auto status = f.pop(result);
        assert(status != dap::Framer::Result::Error);
    }
    assert(result == body);
    assert(f.pop(result) == dap::Framer::Result::NeedMore);
    assert(f.append(dap::Frame("{}") + dap::Frame("[]")));
    assert(f.pop(result) == dap::Framer::Result::Message && result == "{}");
    assert(f.pop(result) == dap::Framer::Result::Message && result == "[]");
    for (const char* invalid : {
        "Content-Length: -1\r\n\r\n", "Content-Length: 0\r\n\r\n", "Content-Length: 9999999999999999999\r\n\r\n",
        "Content-Length: 4194305\r\n\r\n", "Content-Length: 4x\r\n\r\n", "Content-Length: 1\r\nContent-Length: 1\r\n\r\n",
        "Other: 1\r\n\r\n", "Not a header\r\n\r\n"}) {
        f.reset(); assert(f.append(invalid)); assert(f.pop(result) == dap::Framer::Result::Error);
    }
    f.reset(); assert(f.append(std::string(dap::MaxHeaderBytes + 1, 'x')));
    assert(f.pop(result) == dap::Framer::Result::Error);
    f.reset(); assert(!f.append(std::string(dap::MaxMessageBytes + dap::MaxHeaderBytes + 1, 'x')));
    f.reset(); assert(f.append("content-length:\t2 \r\nContent-Type: application/json\r\n\r\n{}"));
    assert(f.pop(result) == dap::Framer::Result::Message && result == "{}");
    assert(dap::QuoteWindowsArgument(L"") == L"\"\"");
    assert(dap::QuoteWindowsArgument(L"c:\\a b\\") == L"\"c:\\a b\\\\\"");
    assert(dap::QuoteWindowsArgument(L"a\\\"b") == L"\"a\\\\\\\"b\"");
    ManagedDebugger debugger;
    assert(debugger.snapshot()->state == ManagedState::Detached);
    assert(!debugger.resume(0, 0, 0));
    assert(!debugger.attach({}));
    assert(!debugger.launch({}));
    assert(!debugger.setBreakpoints(0, "example.cs", {0}));
    assert(!debugger.variables(42, 1, 1));
    ManagedConfig c; c.program = "fixture.dll"; c.adapterPath = "C:\\missing-netcoredbg-test\\netcoredbg.exe";
    assert(debugger.launch(c));
    const auto admitted = debugger.snapshot();
    assert(admitted->state == ManagedState::Starting || admitted->state == ManagedState::Error);
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (debugger.snapshot()->state != ManagedState::Error && std::chrono::steady_clock::now() < until)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    const auto failed = debugger.snapshot();
    assert(failed->state == ManagedState::Error && !failed->error.empty());
    assert(!debugger.resume(failed->session, failed->stopEpoch, 1));
    std::cout << "Managed DAP framing, quoting, bounded parsing, invalid configuration and session checks passed\n";
}
