#pragma once
#include <string>

namespace ds {
// Called on the managed debugger worker. Materializes the pinned private adapter
// from this application's resources; never downloads or searches PATH.
bool ResolveManagedDebuggerAdapter(std::string& path, std::string& error);
}
