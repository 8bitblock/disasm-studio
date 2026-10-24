namespace ds {
struct BehaviorDiscoverySessionTestAccess {
    static void seed(BehaviorDiscoverySession& s) {
        s.target={7,11};s.creationTime=123;s.phase=BehaviorDiscoveryPhase::FinishAction;
        auto a=std::make_shared<PrismReport>();a->totalSamples=100;a->quality.collector=PrismCollectorKind::Etw;
        a->quality.sampledEvents=100;a->quality.samplesWithStacks=100;
        a->functions.push_back({"owned",0x1010,20,20});
        s.trials={{{5000,a},{15000,a}}};s.ranges_={{0x1000,0x100,0x4000}};
        s.activity.comparedTrials=77;
    }
    static bool launch(BehaviorDiscoverySession& s, detail::OwnedTaskHooks hooks) {
        detail::OwnedTaskTestAccess::hooks(s.comparison_,hooks);return s.startComparison();
    }
    static bool pending(const BehaviorDiscoverySession& s){return s.comparison_.valid();}
    static bool ready(const BehaviorDiscoverySession& s){return s.comparison_.ready();}
};
}

static void checkOwnedFeatureTasks(const std::string& path) { ds::SignatureUiFixtureAccess::checkOwnedFeatureTasks(path); }

void ds::SignatureUiFixtureAccess::checkOwnedFeatureTasks(const std::string& path) {
    const int before=failures;
    const auto await=[&](auto&& predicate) {
        const auto deadline=GetTickCount64()+5000;
        while(!predicate()&&GetTickCount64()<deadline)Sleep(1);
        CHECK(predicate());
    };
    for(int phase:{0,1}) for(bool allocation:{false,true}) {
        BehaviorDiscoverySession s;BehaviorDiscoverySessionTestAccess::seed(s);
        const auto original=s.trials[0].action.report;
        test::OwnedTaskGate gate;gate.failLaunch=phase;gate.launchBadAlloc=allocation;
        CHECK(!BehaviorDiscoverySessionTestAccess::launch(s,gate.hooks(false)));
        CHECK(!BehaviorDiscoverySessionTestAccess::pending(s)&&s.phase==BehaviorDiscoveryPhase::Failed);
        CHECK(s.trials.size()==1&&s.trials[0].action.report==original&&s.activity.comparedTrials==77);
        CHECK(s.target.pid==7&&s.target.sessionGeneration==11&&s.creationTime==123);
    }
    {
        BehaviorDiscoverySession s;BehaviorDiscoverySessionTestAccess::seed(s);
        test::OwnedTaskGate gate;
        CHECK(BehaviorDiscoverySessionTestAccess::launch(s,gate.hooks()));CHECK(gate.waitEntered());
        s.cancel("explicit cancel");CHECK(s.busy());std::string error;
        CHECK(!s.start({7,12},124,0,PrismStartMode::EtwOnly,false,{},error)&&error.find("retiring")!=std::string::npos);
        CHECK(s.target.sessionGeneration==11&&s.trials.size()==1&&s.activity.comparedTrials==77);
        gate.release();await([&]{s.tick({7,11},0);return !BehaviorDiscoverySessionTestAccess::pending(s);});
        CHECK(s.phase==BehaviorDiscoveryPhase::Failed&&s.activity.comparedTrials==77&&s.status=="explicit cancel");
        CHECK(s.start({7,12},124,0,PrismStartMode::EtwOnly,false,{},error));
        CHECK(s.trials.empty()&&s.activity.comparedTrials==0);s.cancel("finished");
    }
    {
        BehaviorDiscoverySession s;BehaviorDiscoverySessionTestAccess::seed(s);
        test::OwnedTaskGate gate;gate.released=true;gate.failWork=true;
        CHECK(BehaviorDiscoverySessionTestAccess::launch(s,gate.hooks()));
        await([&]{s.tick({7,11},0);return !BehaviorDiscoverySessionTestAccess::pending(s);});
        CHECK(s.phase==BehaviorDiscoveryPhase::Failed&&s.status.find("injected owned completion failure")!=std::string::npos);
        CHECK(s.trials.size()==1&&s.activity.comparedTrials==77);
    }
    {
        BehaviorDiscoverySession s;BehaviorDiscoverySessionTestAccess::seed(s);
        CHECK(BehaviorDiscoverySessionTestAccess::launch(s,{}));
        await([&]{return BehaviorDiscoverySessionTestAccess::ready(s);});
        CHECK(!BehaviorDiscoverySessionTestAccess::launch(s,{}));
        s.tick({7,12},0);CHECK(s.phase==BehaviorDiscoveryPhase::Failed&&s.activity.comparedTrials==77);
    }
    {
        BehaviorDiscoverySession s;BehaviorDiscoverySessionTestAccess::seed(s);
        CHECK(BehaviorDiscoverySessionTestAccess::launch(s,{}));
        await([&]{s.tick({7,11},0);return !BehaviorDiscoverySessionTestAccess::pending(s);});
        CHECK(s.phase==BehaviorDiscoveryPhase::Complete&&s.activity.comparedTrials==1);
        CHECK(s.activity.candidates.size()==1&&s.activity.candidates[0].address==0x4000);
    }
    {
        test::OwnedTaskGate gate;std::atomic_bool closing=false,closed=false,started=false;
        std::thread thread([&]{{BehaviorDiscoverySession s;BehaviorDiscoverySessionTestAccess::seed(s);
            started=BehaviorDiscoverySessionTestAccess::launch(s,gate.hooks());closing=true;}closed=true;});
        CHECK(gate.waitEntered());await([&]{return closing.load();});CHECK(started);Sleep(20);CHECK(!closed);
        gate.release();thread.join();CHECK(closed);
    }

    AppContext ctx;
    const auto encoded=[](const SignatureLibrary& library){std::string result,error;CHECK(SerializeSignatureLibrary(library,result,error));return result;};
    SignatureLibrary original=StarterSignatureLibrary();std::string seedError;
    CHECK(SaveSignatureLibraryFile(DefaultSignatureLibraryPath(),original,seedError));
    const auto loaded=LoadSignatureLibraryFile(DefaultSignatureLibraryPath(),original);
    CHECK(loaded.source!=atomic_file::ReadSource::None&&!original.entries.empty());const auto originalText=encoded(original);
    const auto originalDisk=[&]{SignatureLibrary disk;CHECK(LoadSignatureLibraryFile(DefaultSignatureLibraryPath(),disk).source!=atomic_file::ReadSource::None);return encoded(disk);};
    auto candidate=original;candidate.entries[0].name="owned task candidate";
    const auto candidateText=encoded(candidate);
    const std::filesystem::path exportPath=path+".owned-export.json";
    const std::filesystem::path importPath=path+".owned-import.json";
    std::string error;CHECK(SaveSignatureLibraryFile(importPath,candidate,error));
    for(int phase:{0,1}) for(bool allocation:{false,true}) {
        test::OwnedTaskGate gate;gate.failLaunch=phase;gate.launchBadAlloc=allocation;
        {SigScannerTab loading;detail::OwnedTaskTestAccess::hooks(loading.libraryIo_,gate.hooks(false));
         loading.pollLibrary(ctx);CHECK(!loading.libraryBusy()&&loading.libraryFailed_&&loading.sigs_.empty());CHECK(originalDisk()==originalText);}
        SigScannerTab s;s.libraryStarted_=s.libraryReady_=true;s.adoptLibrary(original);
        detail::OwnedTaskTestAccess::hooks(s.libraryIo_,gate.hooks(false));
        s.saveLibrary(candidate,"saved");CHECK(!s.libraryBusy()&&s.libraryFailed_&&s.libraryRetry_);
        CHECK(encoded(*s.libraryRetry_)==candidateText&&encoded(s.librarySnapshot())==originalText&&originalDisk()==originalText);
        s.startLibraryImport(importPath);CHECK(!s.libraryBusy()&&encoded(s.librarySnapshot())==originalText&&originalDisk()==originalText);
        s.startLibraryExport(exportPath);CHECK(!s.libraryBusy()&&!std::filesystem::exists(exportPath));
    }
    for(int action=0;action<4;++action) {
        SigScannerTab s;s.libraryStarted_=action!=0;s.libraryReady_=action!=0;if(action)s.adoptLibrary(original);
        test::OwnedTaskGate gate;gate.released=true;gate.failWork=true;detail::OwnedTaskTestAccess::hooks(s.libraryIo_,gate.hooks());
        if(action==0)s.pollLibrary(ctx);if(action==1)s.saveLibrary(candidate,"saved");if(action==2)s.startLibraryImport(importPath);if(action==3)s.startLibraryExport(exportPath);
        await([&]{s.pollLibrary(ctx);return !s.libraryBusy();});
        CHECK(s.libraryFailed_&&s.libraryStatus_.find("injected owned completion failure")!=std::string::npos);
        CHECK(originalDisk()==originalText&&!std::filesystem::exists(exportPath));
        CHECK(action==0?s.sigs_.empty():encoded(s.librarySnapshot())==originalText);
    }
    {
        SigScannerTab s;s.libraryStarted_=s.libraryReady_=true;s.adoptLibrary(original);
        test::OwnedTaskGate gate;detail::OwnedTaskTestAccess::hooks(s.libraryIo_,gate.hooks());
        auto submitted=candidate;s.saveLibrary(submitted,"exact candidate saved");CHECK(gate.waitEntered());
        submitted.entries.clear();s.startLibraryImport(importPath);s.startLibraryExport(exportPath);
        CHECK(!std::filesystem::exists(exportPath)&&encoded(s.librarySnapshot())==originalText);
        gate.release();await([&]{return s.libraryIo_.ready();});
        s.startLibraryExport(exportPath);CHECK(!std::filesystem::exists(exportPath));
        s.pollLibrary(ctx);CHECK(!s.libraryBusy()&&!s.libraryFailed_&&s.libraryStatus_=="exact candidate saved");
        CHECK(encoded(s.librarySnapshot())==candidateText&&originalDisk()==candidateText);
        CHECK(SaveSignatureLibraryFile(DefaultSignatureLibraryPath(),original,error));
    }
    {
        SigScannerTab s;s.libraryStarted_=s.libraryReady_=true;s.adoptLibrary(original);
        SignatureLibrary expected;CHECK(MergeSignatureLibrary(original,candidate,expected,error));
        test::OwnedTaskGate gate;detail::OwnedTaskTestAccess::hooks(s.libraryIo_,gate.hooks());
        auto submitted=importPath;s.startLibraryImport(submitted);submitted=exportPath;
        CHECK(gate.waitEntered());CHECK(encoded(s.librarySnapshot())==originalText);
        gate.release();await([&]{s.pollLibrary(ctx);return !s.libraryBusy();});
        CHECK(!s.libraryFailed_&&encoded(s.librarySnapshot())==encoded(expected)&&originalDisk()==encoded(expected));
        CHECK(SaveSignatureLibraryFile(DefaultSignatureLibraryPath(),original,error));
    }
    {
        test::OwnedTaskGate gate;std::atomic_bool closing=false,closed=false;
        std::thread thread([&]{{SigScannerTab s;s.libraryStarted_=s.libraryReady_=true;s.adoptLibrary(original);
            detail::OwnedTaskTestAccess::hooks(s.libraryIo_,gate.hooks());s.startLibraryExport(exportPath);closing=true;}closed=true;});
        CHECK(gate.waitEntered());await([&]{return closing.load();});Sleep(20);CHECK(!closed);
        gate.release();thread.join();CHECK(closed);
        SignatureLibrary output;CHECK(LoadSignatureLibraryFile(exportPath,output).source!=atomic_file::ReadSource::None);
        CHECK(encoded(output)==originalText&&originalDisk()==originalText);
    }
    std::printf("Owned feature task lifetime: %s (%d new failure(s))\n",failures==before?"passed":"FAILED",failures-before);
}
