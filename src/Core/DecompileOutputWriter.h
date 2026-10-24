#pragma once
#include "DecompileOutput.h"
#include <exception>
#include <string_view>

namespace ds {

// Internal producer/writer contract. Syntax classification never creates a
// semantic binding: only value()/callee() can supply one, before concatenation.
struct DecompileOutputRefusal final : std::exception {
    DecompileOutputStatus status;
    explicit DecompileOutputRefusal(DecompileOutputStatus value) : status(value) {}
    const char* what() const noexcept override;
};
struct DecompileOutputSpan {
    size_t offset = 0, length = 0;
    DecompileTokenKind kind = DecompileTokenKind::Identifier;
    uint32_t group = 0;
    DecompileIRValueId value = 0;
    bool reads = false, writes = false;
    uint64_t target = 0;
    bool targetValid = false;
    SourceOrigin callSite;
    uint32_t temporary = 0;
};
class DecompileOutputFragment {
public:
    std::string text;
    std::vector<DecompileOutputSpan> spans;
    DecompileOutputFragment() = default;
    DecompileOutputFragment(std::string value);
    DecompileOutputFragment(const char* value) : DecompileOutputFragment(std::string(value)) {}
    bool empty() const { return text.empty(); }
    void value(DecompileIRValueId id, uint32_t group, bool reads, bool writes, uint32_t temporary = 0);
    void callee(uint64_t target, bool valid, SourceOrigin callSite);
    friend DecompileOutputFragment operator+(DecompileOutputFragment left,
                                             const DecompileOutputFragment& right);
};

class DecompileOutputWriter {
    struct Operation { uint64_t address; const DecompileIROperation* value; };
    const DecompileIRFunction* ir_;
    const DecompilePresentationBindings* bindings_;
    const DecompileOutputControl& control_;
    std::vector<Operation> operations_;
    std::vector<uint32_t> visited_;
    std::vector<DecompileIRValueId> work_;
    size_t remaining_, origins_ = 0, nestedBytes_ = 0;
    uint32_t visit_ = 0;
    DecompResult result_;
    void checkWork(size_t count = 1);
    void checkStorage();
    void mergeOrigin(std::vector<SourceOrigin>& origins, SourceOrigin origin);
    void enrich(std::vector<SourceOrigin>& origins);
public:
    DecompileOutputWriter(const DecompileIRFunction* ir,
                          const DecompileOutputControl& control, bool python,
                          const DecompilePresentationBindings* bindings = nullptr);
    void line(const DecompileOutputFragment& text, SourceOrigin origin = {},
              std::vector<SourceOrigin> origins = {});
    void registerName(const std::string& name, const std::string& storage);
    DecompResult finish();
};

// No allocation or recursion. Saturates on overflow or an excessive nesting
// chain; callers can reject before copying/rendering untrusted model storage.
size_t EstimateDecompileOutputRetainedBytes(const DecompResult& result) noexcept;
size_t MeasureDecompileOutputModel(const DecompilePresentation& program,
    const DecompileOutputControl& control, size_t& remaining);
void ValidateDecompileOutputModel(const DecompilePresentation& program,
    const DecompilePresentationBindings* bindings, const DecompileOutputControl& control);

} // namespace ds
