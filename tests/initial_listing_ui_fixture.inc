// Queue authored worker results into an idle production service so the real
// Binary View consumer can be checked without a timing-dependent long analysis.
namespace ds {
struct AnalysisServiceResultTestAccess {
    static void publish(AnalysisService& service, AnalysisResult result) {
        std::lock_guard<std::mutex> lock(service.mtx_);
        service.results_.push_back(std::move(result));
    }
};
}

static void checkInitialListingAdoption(const std::string& path) { ds::ListingUiFixtureAccess::checkInitialListingAdoption(path); }

void ds::ListingUiFixtureAccess::checkInitialListingAdoption(const std::string& path) {
    Fixture f(path);
    f.tab->mainView_ = 2; // keep normal Hex navigation while results arrive
    f.tab->listingTopology_.clear(f.tab->listingTopologyOwner(f.ctx));
    f.tab->listingTopology_.acknowledgeBuild(f.tab->listingSig(f.ctx));
    const uint64_t revision = f.tab->listingTopology_.layoutRevision();
    auto initial = [&] {
        AnalysisResult result;
        result.epoch = f.ctx.staticAnalysis().epoch();
        result.kinds = K_Funcs | K_Strings | K_Listing;
        result.imageRevision = f.ctx.staticBinary().imageRevision();
        result.decoderSignature = AnalysisIsaSignature(f.ctx.staticDecoderConfig());
        result.set<ListingAnalysisOutput>().initial = true;
        result.listingRevision = revision;
        ListRowR page;
        page.type = ListingRowType::CodePage;
        page.sectionIndex = 0;
        page.addr = 0; page.aux = 4096; page.codeRegion = 1;
        result.as<ListingAnalysisOutput>().listRows.push_back(page);
        return result;
    };
    auto deliver = [&](AnalysisResult result) {
        AnalysisServiceResultTestAccess::publish(f.ctx.staticAnalysis(), std::move(result));
        f.assemblyFrame(true);
    };
    auto stale = initial();
    --stale.epoch;
    deliver(std::move(stale));
    CHECK(f.tab->listingTopology_.rows().empty());
    stale = initial();
    ++stale.listingRevision;
    deliver(std::move(stale));
    CHECK(f.tab->listingTopology_.rows().empty());
    stale = initial();
    stale.moduleBase = 0x400000;
    deliver(std::move(stale));
    CHECK(f.tab->listingTopology_.rows().empty());

    deliver(initial());
    CHECK(f.tab->listingTopology_.rows().size() == 1);
    CHECK(f.tab->listingTopology_.codePages() == 1 && f.tab->listingTopology_.codeBytes() == 4096);
    CHECK(f.tab->ensureListingCodePage(f.ctx, 0) != nullptr);
    CHECK(f.tab->listingInstructionBoundaryExact(0));
    frame([&] { f.tab->navigateToFileOffset(f.ctx, FileOffset{8}); });
    const auto location = f.ctx.staticNavigation().current();
    CHECK(location.addressSpace() == DocumentAddressSpace::FileOffset && location.va() == 8);

    auto final = initial();
    final.as<ListingAnalysisOutput>().initial = false;
    final.as<ListingAnalysisOutput>().listRows.front().addr = 16;
    final.as<ListingAnalysisOutput>().listRows.front().aux -= 16;
    ListRowR data;
    data.type = ListingRowType::DataDirective;
    data.addr = 0; data.dataSize = 16; data.sectionIndex = 0;
    final.as<ListingAnalysisOutput>().listRows.insert(final.as<ListingAnalysisOutput>().listRows.begin(), data);
    deliver(std::move(final));
    CHECK(f.tab->listingTopology_.rows().size() == 2);
    CHECK(f.tab->listingTopology_.rows().front().type == ListingRowType::DataDirective);
    CHECK(f.tab->listingTopology_.codeBytes() == 4080);
    CHECK(f.ctx.staticNavigation().current() == location);

    // A late/refreshed initial topology must not erase classified data or the
    // analyst's location. A final same-revision result remains replaceable.
    deliver(initial());
    CHECK(f.tab->listingTopology_.rows().size() == 2);
    CHECK(f.tab->listingTopology_.rows().front().type == ListingRowType::DataDirective);
    CHECK(f.ctx.staticNavigation().current() == location);
    auto next = initial();
    next.as<ListingAnalysisOutput>().initial = false;
    deliver(std::move(next));
    CHECK(f.tab->listingTopology_.rows().size() == 1);
    CHECK(f.tab->listingTopology_.rows().front().type == ListingRowType::CodePage);
    CHECK(f.ctx.staticNavigation().current() == location);
}
