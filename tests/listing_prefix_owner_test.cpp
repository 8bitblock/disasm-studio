#include "../src/Core/AnalysisService.h"
#include "../src/Core/BinaryFile.h"
#include <fstream>
#include <filesystem>
#include <thread>
#include <cstdio>
using namespace ds;
struct LongDecoder final : IDisassembler {
    std::shared_ptr<std::atomic<size_t>> maximum;
    explicit LongDecoder(std::shared_ptr<std::atomic<size_t>> value):maximum(std::move(value)){}
    Engine engine() const override{return Engine::Zydis;}
    const char* engineName() const override{return "bounded-prefix-fixture";}
    std::vector<Instruction> disassemble(const uint8_t*,size_t,uint64_t,size_t) override{return {};}
    bool decodeOne(const uint8_t*,size_t available,uint64_t address,Instruction& out) override {
        auto old=maximum->load();while(old<available&&!maximum->compare_exchange_weak(old,available)){}
        const uint32_t length=address==0?65536:1;
        if(available<length)return false;
        out={};out.address=address;out.length=length;out.mnemonic="nop";return true;
    }
};
int main(int argc,char** argv) {
    const auto fixturePath = argc > 1 ? std::filesystem::path(argv[1]) :
        std::filesystem::path(argv[0]).replace_extension(".fixture.bin");
    const std::string pathStorage = fixturePath.string();
    const char* path = pathStorage.c_str();
    {std::ofstream file(path,std::ios::binary);std::vector<char> bytes(20*4096,'\x90');file.write(bytes.data(),bytes.size());}
    BinaryFile binary;if(!binary.loadRaw(path,0))return 3;
    auto maximum=std::make_shared<std::atomic<size_t>>(0);
    AnalysisService service([maximum](const DecoderConfig&){return std::make_unique<LongDecoder>(maximum);},1);
    auto request=[&](uint64_t id,uint64_t readBytes)->AnalysisResult {
        service.requestAnalysis({.source={.binary=&binary,.decoder={Engine::Zydis,Arch::JVM},.epoch=service.epoch()},
            .passes=K_ListingPrefix,.region={0,5*4096,true},.listing={.revision=7},
            .target=ListingPrefixAnalysisInputs{0,9,id,readBytes}});
        const auto until=std::chrono::steady_clock::now()+std::chrono::seconds(5);
        while(std::chrono::steady_clock::now()<until){AnalysisResult out;if(service.tryTakeBulk(out))return out;std::this_thread::sleep_for(std::chrono::milliseconds(1));}
        return {};
    };
    int failures=0;
    const auto check=[&](bool value,const char* message){if(!value){++failures;std::printf("FAIL %s\n",message);}};
    auto wide=request(100,20*4096);
    check(wide.requestId==100&&wide.has<ListingPrefixAnalysisOutput>(),"wide owned result");
    if(wide.has<ListingPrefixAnalysisOutput>()) check(!wide.as<ListingPrefixAnalysisOutput>().listingPrefixCheckpoints.empty()&&wide.as<ListingPrefixAnalysisOutput>().listingPrefixCheckpoints.back().prefixSkip==65536-5*4096,"wide positive control crosses target");
    maximum->store(0);
    auto bounded=request(101,6*4096);
    check(bounded.requestId==101&&bounded.has<ListingPrefixAnalysisOutput>(),"bounded owned result");
    if(bounded.has<ListingPrefixAnalysisOutput>()) check(bounded.as<ListingPrefixAnalysisOutput>().listingPrefixValid&&!bounded.as<ListingPrefixAnalysisOutput>().listingPrefixCheckpoints.empty()&&bounded.as<ListingPrefixAnalysisOutput>().listingPrefixCheckpoints.back().prefixSkip==0,"different read domain refuses crossing data island");
    check(maximum->load()<=6*4096,"worker honors code-only read span");
    maximum->store(0);auto repeated=request(102,6*4096);
    check(repeated.requestId==102&&repeated.has<ListingPrefixAnalysisOutput>(),"cached completion adopts delivery ticket");
    if(repeated.has<ListingPrefixAnalysisOutput>()) check(!repeated.as<ListingPrefixAnalysisOutput>().listingPrefixCheckpoints.empty()&&repeated.as<ListingPrefixAnalysisOutput>().listingPrefixCheckpoints.back().prefixSkip==0,"cached payload retains bounded domain");
    check(maximum->load()==0&&service.progress().cacheHits>0,"same read domain reuses cache");
    auto empty=request(103,0);check(empty.requestId==103&&empty.has<ListingPrefixAnalysisOutput>()&&!empty.as<ListingPrefixAnalysisOutput>().listingPrefixValid,"missing read ownership grants no bytes");
    service.cancelAndWaitIdle();std::remove(path);
    std::printf("prefix owner worker: %d failures\n",failures);return failures?1:0;
}
