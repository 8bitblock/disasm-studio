#include "Core/DocumentNavigation.h"

#include <cassert>
#include <type_traits>

using namespace ds;

static_assert(!std::is_constructible_v<DocumentLocation, uint64_t>);
static_assert(!std::is_constructible_v<DocumentLocation, RuntimeVA>);

int main() {
    DocumentNavigation history;
    history.navigateTo(ImageVA{0});
    history.navigateTo(FileOffset{0});
    assert(history.backStack().size() == 1);
    assert(history.current().valid() && history.current().va() == 0);
    assert(history.current().addressSpace() == DocumentAddressSpace::FileOffset);
    assert(history.goBack());
    assert(history.current().addressSpace() == DocumentAddressSpace::File);
    history.replaceCurrent({ImageVA{4}, DocumentView::Graph});
    assert(history.goForward()); // selection preserves the forward branch
    assert(history.current().addressSpace() == DocumentAddressSpace::FileOffset);

    const auto before = history.current();
    const size_t count = history.backStack().size();
    history.navigateTo(RuntimeVA{0}, {}); // no session cannot own a LIVE location
    assert(history.current() == before && history.backStack().size() == count);
    history.navigateTo(RuntimeVA{0}, {42, 1});
    history.navigateTo(ImageVA{8});
    history.navigateTo(RuntimeVA{0}, {42, 2}); // same PID, replacement attachment
    history.retireLiveLocations({42, 2});
    assert(history.current().target().sessionGeneration == 2);
    for (const auto& entry : history.backStack())
        assert(entry.addressSpace() != DocumentAddressSpace::Live);
    history.retireLiveLocations();
    assert(history.current().addressSpace() == DocumentAddressSpace::File);
    assert(history.current().va() == 8);
    assert(!history.current().target().valid());

    history.clear();
    for (uint64_t i = 0; i != 2000; ++i) history.navigateTo(ImageVA{i});
    assert(history.backStack().size() == DocumentNavigation::kHistoryLimit);
    for (size_t i = 0; i != DocumentNavigation::kHistoryLimit; ++i) assert(history.goBack());
    assert(!history.goBack());
    assert(history.current().va() == 1999 - DocumentNavigation::kHistoryLimit);
    history.navigateTo(FileOffset{UINT64_MAX});
    assert(history.forwardStack().empty());
    assert(history.current().va() == UINT64_MAX);
}
