//
// ExprAst.cpp — see ExprAst.h. Pure logic, no engine/OS deps.
//
#include "ExprAst.h"

#include <cstdio>

namespace ds {

uint64_t MaskToBits(uint64_t v, uint32_t bits) {
    if (bits >= 64) return v;
    if (bits == 0)  return 0;
    return v & ((1ull << bits) - 1);
}

uint64_t SignExtendTo64(uint64_t v, uint32_t bits) {
    if (bits >= 64 || bits == 0) return v;
    v &= MaskToBits(~0ull, bits);
    const uint64_t sign = 1ull << (bits - 1);
    return (v ^ sign) - sign;   // standard sign-extend trick
}

static ExprRef mk(ExprOp op, uint32_t bits, uint64_t val, std::vector<ExprRef> kids) {
    auto e = std::make_shared<Expr>();
    e->op = op; e->bits = bits; e->val = val; e->kids = std::move(kids);
    return e;
}

static bool isCmp(ExprOp op) {
    switch (op) {
        case ExprOp::Eq: case ExprOp::Ne: case ExprOp::Ult:
        case ExprOp::Ule: case ExprOp::Slt: case ExprOp::Sle: return true;
        default: return false;
    }
}

ExprRef C(uint64_t v, uint32_t bits)            { return mk(ExprOp::Const, bits, MaskToBits(v, bits), {}); }
ExprRef Var(uint64_t id, uint32_t bits)         { return mk(ExprOp::Var, bits, id, {}); }
ExprRef Un(ExprOp op, ExprRef a, uint32_t bits) { return mk(op, bits ? bits : (a ? a->bits : 0), 0, { a }); }
ExprRef Bin(ExprOp op, ExprRef a, ExprRef b, uint32_t bits) {
    const uint32_t w = isCmp(op) ? 1u : (bits ? bits : (a ? a->bits : 0));
    return mk(op, w, 0, { a, b });
}
ExprRef Extract(ExprRef a, uint32_t lowBit, uint32_t bits) { return mk(ExprOp::Extract, bits, lowBit, { a }); }
ExprRef Ext(ExprOp op, ExprRef a, uint32_t bits)           { return mk(op, bits, 0, { a }); }
ExprRef IteE(ExprRef cond, ExprRef a, ExprRef b)           { return mk(ExprOp::Ite, a ? a->bits : 0, 0, { cond, a, b }); }
ExprRef ConcatE(ExprRef hi, ExprRef lo) {
    uint32_t w = (hi ? hi->bits : 0) + (lo ? lo->bits : 0);
    if (w > 64) w = 64;
    return mk(ExprOp::Concat, w, 0, { hi, lo });
}
ExprRef LoadE(ExprRef addr, uint32_t bits) { return mk(ExprOp::Load, bits, 0, { addr }); }

Expr::~Expr() {
    if (kids.empty()) return;
    std::vector<ExprRef> work = std::move(kids);
    while (!work.empty()) {
        ExprRef node = std::move(work.back());
        work.pop_back();
        if (node && node.use_count() == 1 && !node->kids.empty()) {
            Expr* mutableNode = const_cast<Expr*>(node.get());
            for (auto& child : mutableNode->kids) {
                if (child) work.push_back(std::move(child));
            }
            mutableNode->kids.clear();
        }
    }
}

bool EvalConst(const ExprRef& root, uint64_t& out) {
    if (!root) return false;
    struct Frame {
        const Expr* node = nullptr;
        uint8_t step = 0;
        uint64_t a = 0;
        uint64_t b = 0;
    };
    std::vector<Frame> stack;
    stack.push_back({root.get(), 0, 0, 0});
    uint64_t last = 0;

    while (!stack.empty()) {
        Frame& f = stack.back();
        const Expr* e = f.node;
        if (!e) return false;
        const auto& k = e->kids;
        switch (e->op) {
            case ExprOp::Const:
                last = e->val;
                stack.pop_back();
                continue;
            case ExprOp::Var:
            case ExprOp::Load:
                return false;
            case ExprOp::Not:
            case ExprOp::Neg:
            case ExprOp::Extract:
            case ExprOp::ZExt:
            case ExprOp::SExt: {
                if (k.empty()) return false;
                if (f.step == 0) {
                    f.step = 1;
                    stack.push_back({k[0].get(), 0, 0, 0});
                    continue;
                }
                const uint64_t a = last;
                if (e->op == ExprOp::Not) last = MaskToBits(~a, e->bits);
                else if (e->op == ExprOp::Neg) last = MaskToBits(0ull - a, e->bits);
                else if (e->op == ExprOp::Extract) last = MaskToBits(a >> e->val, e->bits);
                else if (e->op == ExprOp::ZExt) last = MaskToBits(a, e->bits);
                else last = MaskToBits(SignExtendTo64(a, k[0]->bits), e->bits);
                stack.pop_back();
                continue;
            }
            case ExprOp::Ite: {
                if (k.size() < 3) return false;
                if (f.step == 0) {
                    f.step = 1;
                    stack.push_back({k[0].get(), 0, 0, 0});
                    continue;
                }
                if (f.step == 1) {
                    const Expr* branch = (last ? k[1] : k[2]).get();
                    f.node = branch;
                    f.step = 0;
                    continue;
                }
                return false;
            }
            default: {
                if (k.size() < 2 || !k[0] || !k[1]) return false;
                if (f.step == 0) {
                    f.step = 1;
                    stack.push_back({k[0].get(), 0, 0, 0});
                    continue;
                }
                if (f.step == 1) {
                    f.a = last;
                    f.step = 2;
                    stack.push_back({k[1].get(), 0, 0, 0});
                    continue;
                }
                const uint64_t a = f.a;
                const uint64_t b = last;
                if (e->op == ExprOp::Concat) {
                    const uint32_t loW = k[1]->bits;
                    last = MaskToBits(((loW >= 64) ? 0ull : (a << loW)) | b, e->bits);
                    stack.pop_back();
                    continue;
                }
                const uint32_t w = k[0]->bits;
                switch (e->op) {
                    case ExprOp::Add: last = MaskToBits(a + b, e->bits); break;
                    case ExprOp::Sub: last = MaskToBits(a - b, e->bits); break;
                    case ExprOp::Mul: last = MaskToBits(a * b, e->bits); break;
                    case ExprOp::UDiv: if (b == 0) return false; last = MaskToBits(a / b, e->bits); break;
                    case ExprOp::URem: if (b == 0) return false; last = MaskToBits(a % b, e->bits); break;
                    case ExprOp::And: last = MaskToBits(a & b, e->bits); break;
                    case ExprOp::Or:  last = MaskToBits(a | b, e->bits); break;
                    case ExprOp::Xor: last = MaskToBits(a ^ b, e->bits); break;
                    case ExprOp::Shl:  last = (b >= w) ? 0 : MaskToBits(a << b, e->bits); break;
                    case ExprOp::LShr: last = (b >= w) ? 0 : MaskToBits(MaskToBits(a, w) >> b, e->bits); break;
                    case ExprOp::AShr: {
                        const int64_t sa = (int64_t)SignExtendTo64(a, w);
                        const uint32_t sh = (b >= 63) ? 63 : (uint32_t)b;
                        last = MaskToBits((uint64_t)(sa >> sh), e->bits);
                        break;
                    }
                    case ExprOp::Eq:  last = (MaskToBits(a, w) == MaskToBits(b, w)) ? 1 : 0; break;
                    case ExprOp::Ne:  last = (MaskToBits(a, w) != MaskToBits(b, w)) ? 1 : 0; break;
                    case ExprOp::Ult: last = (MaskToBits(a, w) <  MaskToBits(b, w)) ? 1 : 0; break;
                    case ExprOp::Ule: last = (MaskToBits(a, w) <= MaskToBits(b, w)) ? 1 : 0; break;
                    case ExprOp::Slt: last = ((int64_t)SignExtendTo64(a, w) <  (int64_t)SignExtendTo64(b, w)) ? 1 : 0; break;
                    case ExprOp::Sle: last = ((int64_t)SignExtendTo64(a, w) <= (int64_t)SignExtendTo64(b, w)) ? 1 : 0; break;
                    default: return false;
                }
                stack.pop_back();
                continue;
            }
        }
    }
    out = last;
    return true;
}

bool ExprEqual(const ExprRef& rootA, const ExprRef& rootB) {
    if (rootA == rootB) return true;
    std::vector<std::pair<const Expr*, const Expr*>> stack;
    stack.emplace_back(rootA.get(), rootB.get());
    while (!stack.empty()) {
        auto [a, b] = stack.back();
        stack.pop_back();
        if (a == b) continue;
        if (!a || !b) return false;
        if (a->op != b->op || a->bits != b->bits || a->val != b->val ||
            a->kids.size() != b->kids.size())
            return false;
        for (size_t i = 0; i < a->kids.size(); ++i) {
            if (a->kids[i] != b->kids[i])
                stack.emplace_back(a->kids[i].get(), b->kids[i].get());
        }
    }
    return true;
}

static const char* opName(ExprOp op) {
    switch (op) {
        case ExprOp::Not: return "~"; case ExprOp::Neg: return "neg";
        case ExprOp::Add: return "+"; case ExprOp::Sub: return "-"; case ExprOp::Mul: return "*";
        case ExprOp::UDiv: return "udiv"; case ExprOp::URem: return "urem";
        case ExprOp::And: return "&"; case ExprOp::Or: return "|"; case ExprOp::Xor: return "^";
        case ExprOp::Shl: return "<<"; case ExprOp::LShr: return ">>u"; case ExprOp::AShr: return ">>s";
        case ExprOp::Eq: return "=="; case ExprOp::Ne: return "!="; case ExprOp::Ult: return "<u";
        case ExprOp::Ule: return "<=u"; case ExprOp::Slt: return "<s"; case ExprOp::Sle: return "<=s";
        case ExprOp::Concat: return "concat"; case ExprOp::Extract: return "extract";
        case ExprOp::ZExt: return "zext"; case ExprOp::SExt: return "sext"; case ExprOp::Ite: return "ite";
        case ExprOp::Load: return "load"; default: return "?";
    }
}

static void exprToStringImpl(const Expr* e, std::string& out, size_t depth) {
    if (!e) { out += "<null>"; return; }
    char buf[64];
    if (e->op == ExprOp::Const) {
        std::snprintf(buf, sizeof(buf), "0x%llX:%u", (unsigned long long)e->val, e->bits);
        out += buf;
        return;
    }
    if (e->op == ExprOp::Var) {
        std::snprintf(buf, sizeof(buf), "v%llu:%u", (unsigned long long)e->val, e->bits);
        out += buf;
        return;
    }
    if (depth >= 256 || out.size() >= 65536) {
        out += "(...)";
        return;
    }
    out += '(';
    out += opName(e->op);
    for (const auto& k : e->kids) {
        out += ' ';
        exprToStringImpl(k.get(), out, depth + 1);
    }
    out += ')';
}

std::string ExprToString(const ExprRef& e) {
    std::string out;
    exprToStringImpl(e.get(), out, 0);
    return out;
}

} // namespace ds
