#include "CfgLayout.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <numeric>
#include <sstream>

namespace ds {
namespace {

std::string formatHexVA(uint64_t va) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(va));
    return buf;
}

std::string toLowerCopy(const std::string& s) {
    std::string out = s;
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

const char* opcodeSpelling(IntermediateOpcode op) noexcept {
    switch (op) {
    case IntermediateOpcode::Copy:                return "copy";
    case IntermediateOpcode::Address:             return "addr";
    case IntermediateOpcode::ZeroExtend:          return "zext";
    case IntermediateOpcode::SignExtend:          return "sext";
    case IntermediateOpcode::Add:                 return "add";
    case IntermediateOpcode::Subtract:            return "sub";
    case IntermediateOpcode::Multiply:            return "mul";
    case IntermediateOpcode::And:                 return "and";
    case IntermediateOpcode::Or:                  return "or";
    case IntermediateOpcode::Xor:                 return "xor";
    case IntermediateOpcode::Not:                 return "not";
    case IntermediateOpcode::Negate:              return "neg";
    case IntermediateOpcode::Compare:             return "cmp";
    case IntermediateOpcode::Test:                return "test";
    case IntermediateOpcode::ShiftLeft:           return "shl";
    case IntermediateOpcode::ShiftRight:          return "shr";
    case IntermediateOpcode::ArithmeticShiftRight:return "sar";
    case IntermediateOpcode::Select:              return "select";
    case IntermediateOpcode::Load:                return "load";
    case IntermediateOpcode::Store:               return "store";
    case IntermediateOpcode::Call:                return "call";
    case IntermediateOpcode::Return:              return "ret";
    case IntermediateOpcode::Branch:              return "br";
    case IntermediateOpcode::NoOperation:         return "nop";
    case IntermediateOpcode::Unknown:
    default:                                      return "uop";
    }
}

std::string formatIrValueRef(DecompileIRValueId id, const DecompileIRFunction& ir) {
    if (id == 0 || id >= ir.values.size()) return "v?";
    const auto& v = ir.values[id];
    if (v.kind == DecompileIRValueKind::Constant && v.constantValid) {
        return formatHexVA(v.constant);
    }
    if (v.hasRegisterLocation && !v.location.name.empty()) {
        return v.location.name + "#" + std::to_string(v.id);
    }
    if (v.memoryState) return "mem#" + std::to_string(v.id);
    if (v.flagState) return "flags#" + std::to_string(v.id);
    return "v" + std::to_string(v.id);
}

std::vector<std::string> splitTextLines(const std::string& text) {
    std::vector<std::string> lines;
    size_t start = 0;
    while (start < text.size()) {
        const size_t nl = text.find('\n', start);
        if (nl == std::string::npos) {
            lines.push_back(text.substr(start));
            break;
        }
        lines.push_back(text.substr(start, nl - start));
        start = nl + 1;
    }
    return lines;
}

std::string trimLeftSpaces(const std::string& s) {
    size_t i = 0;
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) ++i;
    // Keep up to 4 spaces of local nesting if deeply indented
    const size_t keep = (i > 4) ? std::min<size_t>(4, i - 4) : 0;
    return std::string(keep, ' ') + s.substr(i);
}

std::string synthesizeFallbackPythonLine(const Instruction& in) {
    const std::string mnem = toLowerCopy(in.mnemonic);
    const std::string& ops = in.operands;
    if (mnem == "nop") return "pass";
    if (in.isRet || in.flow.kind == FlowKind::Return) return "return rax";
    if (mnem == "call") return "rax = call(" + (ops.empty() ? std::string("target") : ops) + ")";
    const size_t comma = ops.find(',');
    const std::string lhs = (comma != std::string::npos) ? ops.substr(0, comma) : ops;
    std::string rhs = (comma != std::string::npos) ? ops.substr(comma + 1) : std::string();
    while (!rhs.empty() && rhs.front() == ' ') rhs.erase(rhs.begin());

    if ((mnem == "xor" || mnem == "sub") && !lhs.empty() && lhs == rhs) {
        return lhs + " = 0";
    }
    if (mnem == "mov" || mnem == "movzx" || mnem == "movsx" || mnem == "movsxd" || mnem == "lea") {
        return lhs + " = " + rhs;
    }
    if (mnem == "add") return lhs + " = (" + lhs + " + " + rhs + ") & 0xFFFFFFFFFFFFFFFF";
    if (mnem == "sub") return lhs + " = (" + lhs + " - " + rhs + ") & 0xFFFFFFFFFFFFFFFF";
    if (mnem == "and") return lhs + " &= " + rhs;
    if (mnem == "or")  return lhs + " |= " + rhs;
    if (mnem == "xor") return lhs + " ^= " + rhs;
    if (mnem == "shl" || mnem == "sal") return lhs + " <<= " + rhs;
    if (mnem == "shr" || mnem == "sar") return lhs + " >>= " + rhs;
    if (mnem == "inc") return lhs + " += 1";
    if (mnem == "dec") return lhs + " -= 1";
    if (mnem == "cmp") return "flags = cmp(" + lhs + ", " + rhs + ")";
    if (mnem == "test") return "flags = (" + lhs + " & " + rhs + ")";
    if (mnem == "jmp") return "goto(" + ops + ")";
    if (!mnem.empty() && mnem.front() == 'j') {
        return "if cond_" + mnem.substr(1) + "(flags): goto(" + ops + ")";
    }
    if (mnem == "push") return "stack.push(" + ops + ")";
    if (mnem == "pop") return ops + " = stack.pop()";
    return "# " + in.mnemonic + (ops.empty() ? "" : (" " + ops));
}

void buildEdgeWaypoints(const CfgVisualNode& src, const CfgVisualNode& dst, CfgVisualEdge& edge, float laneOffsetPx) {
    edge.waypoints.clear();
    const float srcCenterX = src.x + src.width * 0.5f;
    float portOffset = 0.0f;
    if (edge.polarity == CfgEdgePolarity::TrueBranch) portOffset = -std::min(32.0f, src.width * 0.16f);
    else if (edge.polarity == CfgEdgePolarity::FalseFallthrough) portOffset = std::min(32.0f, src.width * 0.16f);

    const float startX = srcCenterX + portOffset;
    const float startY = src.y + src.height;
    const float endX = dst.x + dst.width * 0.5f;
    const float endY = dst.y;

    edge.waypoints.push_back({startX, startY});

    if (edge.isBackEdge || endY <= startY + 12.0f) {
        // Route loop back-edges cleanly outside the outer margin of the two blocks
        const float gutterX = std::min(src.x, dst.x) - (28.0f + laneOffsetPx);
        edge.waypoints.push_back({startX, startY + 18.0f});
        edge.waypoints.push_back({gutterX, startY + 18.0f});
        edge.waypoints.push_back({gutterX, endY - 18.0f});
        edge.waypoints.push_back({endX, endY - 18.0f});
        edge.waypoints.push_back({endX, endY});
    } else {
        const float midY = startY + (endY - startY) * 0.5f;
        if (std::fabs(endX - startX) > 3.0f) {
            edge.waypoints.push_back({startX, midY});
            edge.waypoints.push_back({endX, midY});
        }
        edge.waypoints.push_back({endX, endY});
    }
}

} // namespace

void RecomputeCfgEdgesAndBounds(CfgVisualModel& model) {
    if (model.nodes.empty()) {
        model.canvasMinX = 0.0f;
        model.canvasMinY = 0.0f;
        model.canvasMaxX = 640.0f;
        model.canvasMaxY = 480.0f;
        return;
    }

    float minX = model.nodes[0].x;
    float minY = model.nodes[0].y;
    float maxX = model.nodes[0].x + model.nodes[0].width;
    float maxY = model.nodes[0].y + model.nodes[0].height;

    for (const auto& n : model.nodes) {
        minX = std::min(minX, n.x);
        minY = std::min(minY, n.y);
        maxX = std::max(maxX, n.x + n.width);
        maxY = std::max(maxY, n.y + n.height);
    }

    uint32_t backLane = 0;
    for (auto& e : model.edges) {
        if (e.fromBlock >= model.nodes.size() || e.toBlock >= model.nodes.size()) continue;
        const float laneOff = e.isBackEdge ? static_cast<float>((backLane++ % 5) * 12) : 0.0f;
        buildEdgeWaypoints(model.nodes[e.fromBlock], model.nodes[e.toBlock], e, laneOff);
        for (const auto& pt : e.waypoints) {
            minX = std::min(minX, pt.x);
            minY = std::min(minY, pt.y);
            maxX = std::max(maxX, pt.x);
            maxY = std::max(maxY, pt.y);
        }
    }

    model.canvasMinX = minX - 48.0f;
    model.canvasMinY = minY - 48.0f;
    model.canvasMaxX = maxX + 48.0f;
    model.canvasMaxY = maxY + 48.0f;
}

CfgVisualModel BuildCfgVisualModel(
    const ControlFlowGraph& cfg,
    const DecompResult* cDecomp,
    const DecompResult* pyDecomp,
    const DecompileIRFunction* suppliedIr,
    const SnippetEmulatorResult* emulatedRun,
    const CfgLayoutOptions& options) {
    CfgVisualModel model;
    model.functionStartVA = cfg.funcStart;
    model.complete = cfg.complete;
    model.incompleteReason = cfg.incompleteReason;

    const size_t N = cfg.blocks.size();
    if (N == 0) return model;

    // 1. Obtain or synthesize Normalized SSA Micro-IR so every block has authoritative IR lines.
    DecompileIRFunction ownedIr;
    const DecompileIRFunction* ir = suppliedIr;
    if (!ir && cDecomp && cDecomp->normalizedIR) {
        ir = cDecomp->normalizedIR.get();
    }
    if (!ir && pyDecomp && pyDecomp->normalizedIR) {
        ir = pyDecomp->normalizedIR.get();
    }
    if (!ir) {
        ownedIr = BuildNormalizedDecompilerIR(cfg);
        ir = &ownedIr;
    }

    // 2. Obtain or synthesize Python lines mapped to instruction/block VAs.
    DecompResult ownedPy;
    const DecompResult* py = pyDecomp;
    if (!py && cDecomp && !cDecomp->text.empty()) {
        if (cDecomp->language == DecompileLanguage::Python) {
            py = cDecomp;
        } else {
            DecompilePythonOptions pyOpt;
            pyOpt.emitTypeHints = true;
            ownedPy = DecompileToPython(*cDecomp, pyOpt);
            py = &ownedPy;
        }
    }
    std::vector<std::string> pyRawLines;
    if (py && !py->text.empty()) {
        pyRawLines = splitTextLines(py->text);
    }

    // 3. Index SnippetEmulator trace steps & block-to-block transitions.
    std::unordered_map<uint64_t, uint32_t> emuStepHits;
    std::unordered_map<size_t, uint32_t> emuBlockVisits;
    std::unordered_map<uint64_t, uint32_t> emuEdgeHits; // (fromBlock << 32) | toBlock

    auto findBlockContainingVA = [&](uint64_t va) -> size_t {
        for (size_t bi = 0; bi < N; ++bi) {
            const auto& blk = cfg.blocks[bi];
            if (va >= blk.start && va < blk.end) return bi;
            for (const auto& ins : blk.insns) {
                if (ins.address == va) return bi;
            }
        }
        return SIZE_MAX;
    };

    if (emulatedRun && !emulatedRun->trace.empty()) {
        size_t prevBlock = SIZE_MAX;
        for (const auto& step : emulatedRun->trace) {
            ++emuStepHits[step.va];
            const size_t bi = findBlockContainingVA(step.va);
            if (bi != SIZE_MAX) {
                if (bi != prevBlock) {
                    ++emuBlockVisits[bi];
                    if (prevBlock != SIZE_MAX) {
                        const uint64_t key = (static_cast<uint64_t>(prevBlock) << 32) | static_cast<uint64_t>(bi);
                        ++emuEdgeHits[key];
                    }
                    prevBlock = bi;
                }
            }
        }
    }

    // 4. Build predecessor adjacency and DFS back-edge detection (for loops).
    std::vector<std::vector<size_t>> preds(N);
    for (size_t u = 0; u < N; ++u) {
        for (size_t v : cfg.blocks[u].succ) {
            if (v < N) preds[v].push_back(u);
        }
    }

    std::vector<uint8_t> color(N, 0); // 0=unvisited, 1=onStack, 2=done
    std::unordered_set<uint64_t> backEdges;
    std::unordered_set<size_t> loopHeaders;

    auto dfs = [&](auto& self, size_t u) -> void {
        color[u] = 1;
        for (size_t v : cfg.blocks[u].succ) {
            if (v >= N) continue;
            if (color[v] == 1) {
                backEdges.insert((static_cast<uint64_t>(u) << 32) | static_cast<uint64_t>(v));
                loopHeaders.insert(v);
            } else if (color[v] == 0) {
                self(self, v);
            }
        }
        color[u] = 2;
    };

    // Visit declared roots first, then any disconnected components.
    for (uint64_t rootVA : cfg.roots) {
        const size_t ri = findBlockContainingVA(rootVA);
        if (ri < N && color[ri] == 0) dfs(dfs, ri);
    }
    for (size_t i = 0; i < N; ++i) {
        if (color[i] == 0) dfs(dfs, i);
    }

    // 5. Sugiyama Layer Assignment (longest-path DAG rank ignoring back-edges).
    std::vector<int> indegree(N, 0);
    for (size_t u = 0; u < N; ++u) {
        for (size_t v : cfg.blocks[u].succ) {
            if (v >= N) continue;
            const uint64_t eKey = (static_cast<uint64_t>(u) << 32) | static_cast<uint64_t>(v);
            if (!backEdges.count(eKey)) ++indegree[v];
        }
    }

    std::vector<int> layer(N, 0);
    std::vector<size_t> queue;
    queue.reserve(N);
    for (size_t i = 0; i < N; ++i) {
        if (indegree[i] == 0) queue.push_back(i);
    }
    if (queue.empty()) queue.push_back(0);

    std::vector<uint8_t> placed(N, 0);
    size_t qHead = 0;
    while (qHead < queue.size()) {
        const size_t u = queue[qHead++];
        placed[u] = 1;
        for (size_t v : cfg.blocks[u].succ) {
            if (v >= N) continue;
            const uint64_t eKey = (static_cast<uint64_t>(u) << 32) | static_cast<uint64_t>(v);
            if (backEdges.count(eKey)) continue;
            layer[v] = std::max(layer[v], layer[u] + 1);
            if (--indegree[v] == 0) queue.push_back(v);
        }
        if (qHead == queue.size()) {
            // Break any remaining non-DFS cycle deterministically
            for (size_t k = 0; k < N; ++k) {
                if (!placed[k]) {
                    queue.push_back(k);
                    break;
                }
            }
        }
    }

    int maxLayer = 0;
    for (int l : layer) maxLayer = std::max(maxLayer, l);
    std::vector<std::vector<size_t>> layers(static_cast<size_t>(maxLayer + 1));
    for (size_t i = 0; i < N; ++i) {
        layers[static_cast<size_t>(layer[i])].push_back(i);
    }

    // 6. 4-pass Barycenter Crossing Minimization (down/up sweeps).
    std::vector<float> orderPos(N, 0.0f);
    auto refreshOrderPos = [&]() {
        for (const auto& lvec : layers) {
            for (size_t idx = 0; idx < lvec.size(); ++idx) {
                orderPos[lvec[idx]] = static_cast<float>(idx);
            }
        }
    };
    refreshOrderPos();

    for (int sweep = 0; sweep < 4; ++sweep) {
        if (sweep % 2 == 0) {
            for (size_t l = 1; l < layers.size(); ++l) {
                auto& row = layers[l];
                std::vector<std::pair<float, size_t>> scored;
                scored.reserve(row.size());
                for (size_t idx = 0; idx < row.size(); ++idx) {
                    const size_t u = row[idx];
                    float sum = 0.0f;
                    int cnt = 0;
                    for (size_t p : preds[u]) {
                        const uint64_t eKey = (static_cast<uint64_t>(p) << 32) | static_cast<uint64_t>(u);
                        if (!backEdges.count(eKey) && layer[p] < layer[u]) {
                            sum += orderPos[p];
                            ++cnt;
                        }
                    }
                    const float bary = (cnt > 0) ? (sum / static_cast<float>(cnt)) : static_cast<float>(idx);
                    scored.emplace_back(bary, u);
                }
                std::stable_sort(scored.begin(), scored.end(),
                    [](const auto& a, const auto& b) { return a.first < b.first; });
                for (size_t idx = 0; idx < row.size(); ++idx) row[idx] = scored[idx].second;
                refreshOrderPos();
            }
        } else {
            for (size_t l = layers.size(); l-- > 1;) {
                auto& row = layers[l - 1];
                std::vector<std::pair<float, size_t>> scored;
                scored.reserve(row.size());
                for (size_t idx = 0; idx < row.size(); ++idx) {
                    const size_t u = row[idx];
                    float sum = 0.0f;
                    int cnt = 0;
                    for (size_t s : cfg.blocks[u].succ) {
                        if (s >= N) continue;
                        const uint64_t eKey = (static_cast<uint64_t>(u) << 32) | static_cast<uint64_t>(s);
                        if (!backEdges.count(eKey) && layer[s] > layer[u]) {
                            sum += orderPos[s];
                            ++cnt;
                        }
                    }
                    const float bary = (cnt > 0) ? (sum / static_cast<float>(cnt)) : static_cast<float>(idx);
                    scored.emplace_back(bary, u);
                }
                std::stable_sort(scored.begin(), scored.end(),
                    [](const auto& a, const auto& b) { return a.first < b.first; });
                for (size_t idx = 0; idx < row.size(); ++idx) row[idx] = scored[idx].second;
                refreshOrderPos();
            }
        }
    }

    // 7. Build Assembly, SSA Micro-IR, and Python 3 lines for every block.
    const std::string queryLower = toLowerCopy(options.searchQuery);
    model.nodes.resize(N);

    for (size_t bi = 0; bi < N; ++bi) {
        const auto& blk = cfg.blocks[bi];
        auto& node = model.nodes[bi];
        node.blockIndex = bi;
        node.startVA = blk.start;
        node.endVA = blk.end;
        node.layer = layer[bi];
        node.predecessors = preds[bi];
        node.successors = blk.succ;
        node.isEntry = (bi == 0) ||
                       (std::find(cfg.roots.begin(), cfg.roots.end(), blk.start) != cfg.roots.end());
        node.isReturn = blk.isReturn;
        node.isSwitch = blk.isSwitch;
        node.isLoopHeader = loopHeaders.count(bi) > 0;
        node.isFolded = options.foldedBlockStartVAs.count(blk.start) > 0;

        char titleBuf[64];
        std::snprintf(titleBuf, sizeof(titleBuf), "loc_%llx", static_cast<unsigned long long>(blk.start));
        node.title = titleBuf;

        if (node.isEntry) node.badge = "ENTRY";
        else if (node.isLoopHeader) node.badge = "LOOP";
        else if (node.isSwitch) node.badge = "SWITCH";
        else if (node.isReturn) node.badge = "RET";
        else node.badge = "BB#" + std::to_string(bi);

        if (auto itVisit = emuBlockVisits.find(bi); itVisit != emuBlockVisits.end()) {
            node.visitedByEmulator = true;
            node.emulatorVisitCount = itVisit->second;
        }

        if (options.hasActiveCursorVA &&
            options.activeCursorVA >= blk.start && options.activeCursorVA < blk.end) {
            node.containsActiveCursor = true;
            model.activeBlockIndex = bi;
        }

        // 7a. Assembly lines
        for (size_t ii = 0; ii < blk.insns.size(); ++ii) {
            const auto& ins = blk.insns[ii];
            const uint64_t iva = ins.address;
            if (options.hasActiveCursorVA && options.activeCursorVA == iva) {
                node.containsActiveCursor = true;
                model.activeBlockIndex = bi;
            }
            CfgBlockLine line;
            line.va = iva;
            line.vaValid = true;
            line.addressLabel = formatHexVA(iva);
            line.text = ins.operands.empty() ? ins.mnemonic : (ins.mnemonic + " " + ins.operands);
            line.isBranchOrTerminator = (ii + 1 == blk.insns.size()) &&
                                        (blk.isReturn || blk.isSwitch || blk.succ.size() > 1 || blk.isUncond);
            if (auto hitIt = emuStepHits.find(iva); hitIt != emuStepHits.end()) {
                line.isEmulatedStep = true;
                line.emulatedHitCount = hitIt->second;
            }
            node.assemblyLines.push_back(std::move(line));
        }

        // 7b. SSA Micro-IR lines
        if (ir && bi < ir->blocks.size()) {
            const auto& irBlk = ir->blocks[bi];
            for (DecompileIRValueId phiId : irBlk.entryPhis) {
                if (phiId == 0 || phiId >= ir->values.size()) continue;
                const auto& phiVal = ir->values[phiId];
                std::string phiText = formatIrValueRef(phiId, *ir) + " = phi(";
                for (size_t pi = 0; pi < phiVal.phiInputs.size(); ++pi) {
                    if (pi > 0) phiText += ", ";
                    const auto& inp = phiVal.phiInputs[pi];
                    if (inp.externalEntry) phiText += "entry:";
                    else phiText += "bb" + std::to_string(inp.blockIndex) + ":";
                    phiText += formatIrValueRef(inp.value, *ir);
                }
                phiText += ")";
                CfgBlockLine phiLine;
                phiLine.va = blk.start;
                phiLine.vaValid = true;
                phiLine.addressLabel = "phi";
                phiLine.text = std::move(phiText);
                node.ssaIrLines.push_back(std::move(phiLine));
            }

            for (const auto& op : irBlk.operations) {
                CfgBlockLine irLine;
                irLine.va = op.machine.sourceVA;
                irLine.vaValid = true;
                irLine.addressLabel = formatHexVA(op.machine.sourceVA);

                std::string lhs;
                if (!op.outputs.empty()) {
                    for (size_t oi = 0; oi < op.outputs.size(); ++oi) {
                        if (oi > 0) lhs += ", ";
                        lhs += formatIrValueRef(op.outputs[oi], *ir);
                    }
                } else if (op.flagsOutput != 0 &&
                           (op.machine.opcode == IntermediateOpcode::Compare ||
                            op.machine.opcode == IntermediateOpcode::Test)) {
                    lhs = formatIrValueRef(op.flagsOutput, *ir);
                } else if (op.memoryOutput != 0 && op.machine.writesMemory) {
                    lhs = formatIrValueRef(op.memoryOutput, *ir);
                }

                std::string rhs = opcodeSpelling(op.machine.opcode);
                if (op.machine.widthBits > 0) {
                    rhs += "." + std::to_string(op.machine.widthBits);
                }
                rhs += " ";
                if (op.machine.opcode == IntermediateOpcode::Unknown && !op.machine.instructionText.empty()) {
                    rhs += op.machine.instructionText;
                } else if (!op.inputs.empty()) {
                    for (size_t ii = 0; ii < op.inputs.size(); ++ii) {
                        if (ii > 0) rhs += ", ";
                        rhs += formatIrValueRef(op.inputs[ii], *ir);
                    }
                } else if (op.directCalleeValid) {
                    rhs += formatHexVA(op.directCallee);
                } else if (!op.machine.instructionText.empty()) {
                    rhs += op.machine.instructionText;
                }

                irLine.text = lhs.empty() ? rhs : (lhs + " := " + rhs);
                irLine.isBranchOrTerminator = (op.machine.opcode == IntermediateOpcode::Branch ||
                                               op.machine.opcode == IntermediateOpcode::Return);
                if (auto hitIt = emuStepHits.find(irLine.va); hitIt != emuStepHits.end()) {
                    irLine.isEmulatedStep = true;
                    irLine.emulatedHitCount = hitIt->second;
                }
                node.ssaIrLines.push_back(std::move(irLine));
            }
        }
        if (node.ssaIrLines.empty()) {
            // Fallback 1:1 semantic lift
            for (const auto& ins : blk.insns) {
                const uint64_t iva = ins.address;
                const auto sem = LiftInstructionSemantics(ins, Arch::X64);
                CfgBlockLine irLine;
                irLine.va = iva;
                irLine.vaValid = true;
                irLine.addressLabel = formatHexVA(iva);
                irLine.text = std::string(opcodeSpelling(sem.opcode)) + " " + sem.instructionText;
                node.ssaIrLines.push_back(std::move(irLine));
            }
        }

        // 7c. Python 3 lines mapped to this basic block
        if (py && !pyRawLines.empty()) {
            for (size_t li = 0; li < pyRawLines.size(); ++li) {
                uint64_t lineVa = 0;
                bool matchedBlock = false;
                if (li < py->lineOrigins.size() && py->lineOrigins[li].valid) {
                    const auto& orig = py->lineOrigins[li];
                    lineVa = orig.va;
                    if (orig.va >= blk.start && orig.va < blk.end) matchedBlock = true;
                    if (!matchedBlock) {
                        for (uint64_t sva : orig.supportingVAs) {
                            if (sva >= blk.start && sva < blk.end) {
                                matchedBlock = true;
                                lineVa = sva;
                                break;
                            }
                        }
                    }
                } else if (li < py->lineVA.size() && py->lineVA[li] != 0) {
                    lineVa = py->lineVA[li];
                    if (lineVa >= blk.start && lineVa < blk.end) matchedBlock = true;
                }
                if (matchedBlock) {
                    std::string cleaned = trimLeftSpaces(pyRawLines[li]);
                    if (cleaned.empty()) continue;
                    CfgBlockLine pyLine;
                    pyLine.va = lineVa;
                    pyLine.vaValid = true;
                    pyLine.addressLabel = formatHexVA(lineVa);
                    pyLine.text = std::move(cleaned);
                    if (auto hitIt = emuStepHits.find(lineVa); hitIt != emuStepHits.end()) {
                        pyLine.isEmulatedStep = true;
                        pyLine.emulatedHitCount = hitIt->second;
                    }
                    node.pythonLines.push_back(std::move(pyLine));
                }
            }
        }
        if (node.pythonLines.empty()) {
            for (size_t ii = 0; ii < blk.insns.size(); ++ii) {
                const auto& ins = blk.insns[ii];
                const uint64_t iva = ins.address;
                CfgBlockLine pyLine;
                pyLine.va = iva;
                pyLine.vaValid = true;
                pyLine.addressLabel = formatHexVA(iva);
                pyLine.text = synthesizeFallbackPythonLine(ins);
                pyLine.isBranchOrTerminator = (ii + 1 == blk.insns.size()) &&
                                              (blk.isReturn || blk.succ.size() > 1 || blk.isUncond);
                if (auto hitIt = emuStepHits.find(iva); hitIt != emuStepHits.end()) {
                    pyLine.isEmulatedStep = true;
                    pyLine.emulatedHitCount = hitIt->second;
                }
                node.pythonLines.push_back(std::move(pyLine));
            }
        }

        // 7d. Inline search match across title, address, and all representations
        if (!queryLower.empty()) {
            if (toLowerCopy(node.title).find(queryLower) != std::string::npos ||
                toLowerCopy(formatHexVA(node.startVA)).find(queryLower) != std::string::npos) {
                node.matchesSearch = true;
            }
            auto scanLines = [&](const std::vector<CfgBlockLine>& vec) {
                for (const auto& ln : vec) {
                    if (toLowerCopy(ln.text).find(queryLower) != std::string::npos ||
                        toLowerCopy(ln.addressLabel).find(queryLower) != std::string::npos) {
                        return true;
                    }
                }
                return false;
            };
            if (!node.matchesSearch &&
                (scanLines(node.assemblyLines) || scanLines(node.ssaIrLines) || scanLines(node.pythonLines))) {
                node.matchesSearch = true;
            }
            if (node.matchesSearch) ++model.searchMatchBlockCount;
        }

        // 7e. Compute card dimensions for active display mode
        const auto& activeLines = node.linesForMode(options.displayMode);
        size_t maxChars = node.title.size() + 14;
        if (!node.isFolded) {
            for (const auto& ln : activeLines) {
                maxChars = std::max(maxChars, ln.addressLabel.size() + ln.text.size() + 4);
            }
        }
        const float rawWidth = static_cast<float>(maxChars) * options.charWidthPx + 28.0f;
        node.width = std::clamp(rawWidth, options.minBlockWidthPx, options.maxBlockWidthPx);
        if (node.isFolded) {
            node.height = options.headerHeightPx + 10.0f;
        } else {
            const size_t visibleRows = std::max<size_t>(1, activeLines.size());
            node.height = options.headerHeightPx + static_cast<float>(visibleRows) * options.lineHeightPx + 14.0f;
        }
    }

    // 8. Assign centered horizontal & vertical coordinates per Sugiyama layer, then apply manual drag offsets.
    float currentY = 32.0f;
    for (size_t l = 0; l < layers.size(); ++l) {
        const auto& row = layers[l];
        if (row.empty()) continue;
        float totalRowWidth = 0.0f;
        float maxRowHeight = 0.0f;
        for (size_t idx = 0; idx < row.size(); ++idx) {
            const auto& n = model.nodes[row[idx]];
            totalRowWidth += n.width;
            if (idx > 0) totalRowWidth += options.horizontalGapPx;
            maxRowHeight = std::max(maxRowHeight, n.height);
        }
        float cursorX = -totalRowWidth * 0.5f;
        for (size_t idx = 0; idx < row.size(); ++idx) {
            auto& n = model.nodes[row[idx]];
            n.orderInLayer = static_cast<int>(idx);
            n.x = cursorX;
            n.y = currentY;
            cursorX += n.width + options.horizontalGapPx;

            if (auto offIt = options.manualNodeOffsets.find(n.startVA);
                offIt != options.manualNodeOffsets.end()) {
                n.x += offIt->second.first;
                n.y += offIt->second.second;
            }
        }
        currentY += maxRowHeight + options.verticalGapPx;
    }

    // Shift X so default canvas starts around X >= 40.
    float minPlacedX = model.nodes[0].x;
    for (const auto& n : model.nodes) minPlacedX = std::min(minPlacedX, n.x);
    const float shiftX = 48.0f - minPlacedX;
    for (auto& n : model.nodes) n.x += shiftX;

    // 9. Classify edges (TrueBranch, FalseFallthrough, Unconditional, SwitchCase, LoopBackEdge).
    for (size_t u = 0; u < N; ++u) {
        const auto& blk = cfg.blocks[u];
        uint64_t directTarget = 0;
        bool hasDirectTarget = false;
        uint64_t transferVA = blk.start;
        if (!blk.insns.empty()) {
            const auto& xfer = BlockTransferInstruction(blk);
            transferVA = xfer.address;
            if (xfer.flow.directTargetValid) {
                directTarget = xfer.flow.directTarget;
                hasDirectTarget = true;
            } else if (xfer.branchTarget != 0) {
                directTarget = xfer.branchTarget;
                hasDirectTarget = true;
            }
        }

        const bool isConditional = !blk.isUncond && !blk.isSwitch && !blk.isReturn &&
                                   (blk.succ.size() >= 2 || (blk.succ.size() == 1 && blk.fallthroughTargetValid && hasDirectTarget));

        for (size_t si = 0; si < blk.succ.size(); ++si) {
            const size_t v = blk.succ[si];
            if (v >= N) continue;
            const auto& dstBlk = cfg.blocks[v];

            CfgVisualEdge edge;
            edge.fromBlock = u;
            edge.toBlock = v;
            edge.fromVA = transferVA;
            edge.toVA = dstBlk.start;

            const uint64_t eKey = (static_cast<uint64_t>(u) << 32) | static_cast<uint64_t>(v);
            edge.isBackEdge = backEdges.count(eKey) > 0;
            if (edge.isBackEdge) ++model.loopBackEdgeCount;

            if (blk.isSwitch) {
                edge.polarity = CfgEdgePolarity::SwitchCase;
                std::string caseLabel;
                for (const auto& sc : blk.switchCases) {
                    if (sc.targetValid && sc.target == dstBlk.start) {
                        caseLabel = "case " + std::to_string(sc.value);
                        break;
                    }
                }
                if (caseLabel.empty() && blk.switchDefaultTargetValid && blk.switchDefaultTarget == dstBlk.start) {
                    caseLabel = "default";
                }
                edge.label = caseLabel.empty() ? "case" : caseLabel;
            } else if (isConditional) {
                if (blk.fallthroughTargetValid && dstBlk.start == blk.fallthroughTarget &&
                    !(hasDirectTarget && directTarget == blk.fallthroughTarget)) {
                    edge.polarity = CfgEdgePolarity::FalseFallthrough;
                    edge.label = edge.isBackEdge ? "F (loop)" : "F";
                } else if (hasDirectTarget && dstBlk.start == directTarget) {
                    edge.polarity = CfgEdgePolarity::TrueBranch;
                    edge.label = edge.isBackEdge ? "T (loop)" : "T";
                } else {
                    edge.polarity = (si == 0) ? CfgEdgePolarity::TrueBranch : CfgEdgePolarity::FalseFallthrough;
                    edge.label = (edge.polarity == CfgEdgePolarity::TrueBranch) ? "T" : "F";
                }
            } else if (edge.isBackEdge) {
                edge.polarity = CfgEdgePolarity::LoopBackEdge;
                edge.label = "loop";
            } else {
                edge.polarity = CfgEdgePolarity::Unconditional;
                edge.label = "";
            }

            if (auto hitIt = emuEdgeHits.find(eKey); hitIt != emuEdgeHits.end()) {
                edge.traversedByEmulator = true;
                edge.emulatorTraversalCount = hitIt->second;
            }

            model.edges.push_back(std::move(edge));
        }
    }

    RecomputeCfgEdgesAndBounds(model);
    return model;
}

} // namespace ds
