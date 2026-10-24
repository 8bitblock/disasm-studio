#pragma once
#include "Core/BinaryFile.h"

namespace ds {
// Scenario-specific metadata preparation. Never mutate a const parser result or
// an image already retained by a worker, even in synthetic behavior fixtures.
struct BehaviorImageFixtureAccess {
    static BinaryFile withUnresolvedImport(const BinaryFile& source) {
        BinaryFile image = source;
        auto prepared = std::make_shared<BinaryImageMetadata>(*image.metadata_);
        prepared->imports_.push_back({0, "libfixture.so", "unresolved_symbol", false});
        image.metadata_ = std::move(prepared);
        ++image.imageRevision_;
        image.snapshot_.reset();
        return image;
    }
    static BinaryFile withScalarAndRejectedSymbols(const BinaryFile& source, uint64_t base) {
        BinaryFile image = source;
        auto prepared = std::make_shared<BinaryImageMetadata>(*image.metadata_);
        BinaryFile::Export object;
        object.va = base + 8; object.size = 4; object.mapped = true;
        object.kind = BinaryFile::SymbolKind::Object; object.name = "Ball";
        prepared->exports_.push_back(object);
        object.name = "UnknownWidth"; object.size = 0; prepared->exports_.push_back(object);
        object.name = "ForwardedValue"; object.size = 4; object.forwarded = true;
        prepared->exports_.push_back(object);
        object.name = "ThreadValue"; object.forwarded = false;
        object.kind = BinaryFile::SymbolKind::ThreadLocal; prepared->exports_.push_back(object);
        image.metadata_ = std::move(prepared);
        ++image.imageRevision_;
        image.snapshot_.reset();
        return image;
    }
};
}
