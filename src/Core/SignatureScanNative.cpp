#include "SignatureScanService.h"
#include "Debugger.h"
#include "ProcessManager.h"
#include "../Disasm/DisassemblerFactory.h"
#include <algorithm>
#include <windows.h>
namespace ds {
bool SignatureScanModuleCurrent(Debugger* debugger, const OwnedModuleReadIdentity& owner,
                             bool* unavailable) noexcept {
    try {
        if (!debugger || !owner.valid() || !debugger->memorySessionMatches(owner.target)) return false;
        const auto modules = debugger->modules(owner.target);
        const bool found = std::any_of(modules.begin(), modules.end(), [&](const DbgModule& module) {
            return OwnedModuleReadMatches(owner, {owner.target, RuntimeVA{module.base},
                                                 module.size, module.loadGeneration});
        });
        return found && debugger->memorySessionMatches(owner.target);
    } catch (...) {
        // Unavailable observation is neither an empty inventory nor authority
        // to display or navigate retained mapped results.
        if (unavailable) *unavailable = true;
        return false;
    }
}

static bool sameLiveSession(Debugger* debugger, uint32_t pid, uint64_t generation) {
    if (!debugger || !pid || !generation) return false;
    const DbgSnapshot snapshot = debugger->snapshot();
    return (snapshot.state == DbgState::Running || snapshot.state == DbgState::Paused) && snapshot.pid == pid &&
           snapshot.sessionGeneration == generation;
}

SignatureScanService::Reader MakeSignatureScanReader(Debugger& debugger) {
    SignatureScanService::Reader reader;
    reader.moduleCurrent=[&debugger](const OwnedModuleReadIdentity& owner,bool* unavailable) {
        return SignatureScanModuleCurrent(&debugger,owner,unavailable);
    };
    reader.sessionCurrent=[&debugger](DebugTargetIdentity owner) {
        return sameLiveSession(&debugger,owner.pid,owner.sessionGeneration);
    };
    reader.read=[&debugger](DebugTargetIdentity owner,RuntimeVA address,std::span<uint8_t> bytes) {
        return debugger.readMemoryMasked(owner,address,bytes);
    };
    reader.decoder=[](const DecoderConfig& config) { return MakeDisassembler(config); };
    reader.collect=[&debugger](DebugTargetIdentity target) {
        auto mapped=debugger.queryRegions(target);
        SignatureScanService::LiveMap result;
        result.complete=mapped.complete;
        if (!mapped.complete) result.warning=mapped.error.empty()
            ? "enumeration ended before the full address space" : mapped.error;
        ProcessManager manager;
        const std::vector<ModuleInfo> modules =
            manager.modules(target.pid);
        auto moduleAt = [&](uint64_t address) {
            for (const ModuleInfo& module : modules) {
                if (address >= module.base &&
                    address - module.base < module.size)
                    return module.name.empty()
                        ? module.path : module.name;
            }
            return std::string("live");
        };
        auto protection = [](const MemRegion& region) {
            std::string text = " [";
            text += region.read ? 'r' : '-';
            text += region.write ? 'w' : '-';
            text += region.exec ? 'x' : '-';
            text += ']';
            return text;
        };
        auto appendMapWarning = [&](std::string_view warning) {
            result.complete = false;
            if (!result.warning.empty())
                result.warning += "; ";
            result.warning.append(warning);
        };

        auto& ranges = result.ranges;
        ranges.reserve(mapped.regions.size());
        constexpr size_t rangeMetadataLimit=64u*1024u*1024u;
        size_t rangeMetadata=ranges.capacity()*sizeof(SignatureScanService::LivePatternRange);
        if (rangeMetadata>rangeMetadataLimit) {
            appendMapWarning("readable-region metadata exceeds the scan storage limit");
            return result;
        }
        for (const MemRegion& region : mapped.regions) {
            if (!region.size || !region.read ||
                region.state != MEM_COMMIT ||
                (region.protect &
                    (PAGE_GUARD | PAGE_NOACCESS)) != 0)
                continue;
            if (region.base > UINT64_MAX - (region.size - 1)) {
                appendMapWarning(
                    "an invalid overflowing region was skipped");
                continue;
            }
            auto label=moduleAt(region.base)+protection(region);
            const auto labelBytes=label.capacity()+1;
            if(labelBytes>rangeMetadataLimit-rangeMetadata) {
                appendMapWarning("readable-region metadata reached the scan storage limit");
                break;
            }
            rangeMetadata+=labelBytes;
            ranges.push_back({region.base,region.size,std::move(label)});
        }


        return result;
    };
    return reader;
}
} // namespace ds
