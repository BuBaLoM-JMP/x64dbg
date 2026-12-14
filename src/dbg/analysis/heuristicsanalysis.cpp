#include "heuristicsanalysis.h"

#include "analysis_profiler.h"
#include "comment.h"
#include "console.h"
#include "database_cb_batcher.h"
#include "function.h"
#include "label.h"
#include "module.h"
#include "stringutils.h"

#include <algorithm>
#include <cstring>

HeuristicsAnalysis::HeuristicsAnalysis(duint base, duint size, bool useDatabaseFunctions,
                                       bool useDataPointers, bool applyMarkers)
    : Analysis(base, size),
      mUseDatabaseFunctions(useDatabaseFunctions),
      mUseDataPointers(useDataPointers),
      mApplyMarkers(applyMarkers)
{
}

void HeuristicsAnalysis::collectLayout()
{
    mLayout.clear();
    SHARED_ACQUIRE(LockModules);
    auto info = ModInfoFromAddr(mBase);
    if(info == nullptr || info->headers == nullptr)
        return;

    const auto ntHeaders = info->headers;
    const auto sectionCount = ntHeaders->FileHeader.NumberOfSections;
    const auto section = IMAGE_FIRST_SECTION(ntHeaders);
    for(WORD i = 0; i < sectionCount; i++)
    {
        const auto & header = section[i];
        auto start = DisasmHeuristics::Address(info->base + header.VirtualAddress);
        auto size = DisasmHeuristics::Address(std::max<duint>(header.Misc.VirtualSize, header.SizeOfRawData));
        if(size == 0)
            continue;
        auto end = start + size;
        start = std::max(start, DisasmHeuristics::Address(mBase));
        end = std::min(end, DisasmHeuristics::Address(mBase + mSize));
        if(end <= start)
            continue;
        const bool executable = (header.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        mLayout.emplace_back(start, end, executable);
    }
}

void HeuristicsAnalysis::collectAnchors(std::vector<DisasmHeuristics::Address> & anchors) const
{
    duint entry = 0;
    std::vector<duint> exports;
    std::vector<duint> runtimeFunctions;
    std::vector<duint> parentFunctions;
    std::vector<duint> tlsCallbacks;
    {
        SHARED_ACQUIRE(LockModules);
        auto info = ModInfoFromAddr(mBase);
        if(info != nullptr)
        {
            entry = info->entry;
            for(const auto & exportEntry : info->exports)
            {
                if(exportEntry.forwarded || exportEntry.rva == 0)
                    continue;
                exports.push_back(info->base + exportEntry.rva);
            }
#ifdef _WIN64
            for(const auto & runtimeFunction : info->runtimeFunctions)
                runtimeFunctions.push_back(info->base + runtimeFunction.BeginAddress);
            for(const auto & parentFunction : info->parentFunctions)
                parentFunctions.push_back(info->base + parentFunction.first);
#endif // _WIN64
            tlsCallbacks.assign(info->tlsCallbacks.begin(), info->tlsCallbacks.end());
        }
    }

    auto add = [this, &anchors](duint address)
    {
        if(address >= mBase && address < mBase + mSize)
            anchors.push_back(DisasmHeuristics::Address(address));
    };
    add(entry);
    for(auto address : exports)
        add(address);
    for(auto address : runtimeFunctions)
        add(address);
    for(auto address : parentFunctions)
        add(address);
    for(auto address : tlsCallbacks)
        add(address);

    // User-defined functions are always trusted. The automatically guessed
    // functions are only used on request: they are produced by the heuristic
    // sweep itself and would hide dead code from the detector.
    std::vector<FUNCTIONSINFO> functions;
    FunctionGetList(functions);
    for(const auto & function : functions)
    {
        if(function.start < mBase || function.start >= mBase + mSize)
            continue;
        if(mUseDatabaseFunctions || function.manual)
            anchors.push_back(function.start);
    }

    std::sort(anchors.begin(), anchors.end());
    anchors.erase(std::unique(anchors.begin(), anchors.end()), anchors.end());
}

void HeuristicsAnalysis::printSummary() const
{
    const auto & stats = mResult.stats;
    dprintf("[heuristics] summary: reachable_insns=%zu reachable_bytes=%zu dead_regions=%zu dead_bytes=%zu "
            "junk_bytes=%zu findings=%zu anchors=%zu weak_anchors=%zu\n",
            stats.reachableInstructions, stats.reachableBytes, stats.deadRegions, stats.deadBytes,
            stats.junkBytes, stats.findings, stats.anchors, stats.weakAnchors);

    size_t shown = 0;
    for(const auto & region : mResult.regions)
    {
        if(region.kind != DisasmHeuristics::RegionKind::DeadCode || shown >= 10)
            continue;
        dprintf("[heuristics] dead code 0x%p-0x%p score=%.2f insns=%u reason=%s\n",
                reinterpret_cast<void*>(region.start), reinterpret_cast<void*>(region.end),
                region.confidence, region.instructionCount, region.reason.c_str());
        shown++;
    }

    size_t counts[9] = {};
    for(const auto & finding : mResult.findings)
        counts[size_t(finding.type)]++;
    dprintf("[heuristics] findings: opaque_taken=%zu opaque_not_taken=%zu call_pop=%zu push_ret=%zu "
            "dead_store=%zu overlap=%zu jump_over_junk=%zu useless=%zu jump_next=%zu\n",
            counts[size_t(DisasmHeuristics::FindingType::OpaquePredicateTaken)],
            counts[size_t(DisasmHeuristics::FindingType::OpaquePredicateNotTaken)],
            counts[size_t(DisasmHeuristics::FindingType::CallPopGetPc)],
            counts[size_t(DisasmHeuristics::FindingType::PushRet)],
            counts[size_t(DisasmHeuristics::FindingType::DeadStore)],
            counts[size_t(DisasmHeuristics::FindingType::OverlappingInstruction)],
            counts[size_t(DisasmHeuristics::FindingType::JumpOverJunk)],
            counts[size_t(DisasmHeuristics::FindingType::UselessInstruction)],
            counts[size_t(DisasmHeuristics::FindingType::JumpToNext)]);

    // Diagnostic dump (X64DBG_HEURISTICS_VERBOSE=1): show the instructions at
    // the first suspicious addresses so false positives can be reviewed.
    if(AnalysisProfiler::environment("X64DBG_HEURISTICS_VERBOSE")[0] != '\0')
    {
        Zydis zydis(true);
        size_t dumpedRegions = 0;
        for(const auto & region : mResult.regions)
        {
            if(dumpedRegions >= 20)
                break;
            if(region.kind != DisasmHeuristics::RegionKind::DeadCode)
                continue;
            dprintf("[heuristics] verbose region 0x%p-0x%p score=%.2f (%s)\n",
                    reinterpret_cast<void*>(region.start), reinterpret_cast<void*>(region.end),
                    region.confidence, region.reason.c_str());
            DisasmHeuristics::Address cursor = region.start;
            for(int line = 0; line < 8 && cursor >= mBase && cursor - mBase < mSize; line++)
            {
                if(!zydis.Disassemble(cursor, mData + (cursor - mBase)))
                    break;
                dprintf("[heuristics]   +0x%02X %s\n", unsigned(cursor - region.start),
                        zydis.InstructionText().c_str());
                cursor += zydis.Size();
            }
            dumpedRegions++;
        }

        size_t dumped = 0;
        for(const auto & finding : mResult.findings)
        {
            if(dumped >= 40)
                break;
            if(finding.type != DisasmHeuristics::FindingType::DeadStore &&
               finding.type != DisasmHeuristics::FindingType::OpaquePredicateTaken &&
               finding.type != DisasmHeuristics::FindingType::OpaquePredicateNotTaken &&
               finding.type != DisasmHeuristics::FindingType::JumpOverJunk &&
               finding.type != DisasmHeuristics::FindingType::UselessInstruction &&
               finding.type != DisasmHeuristics::FindingType::JumpToNext &&
               finding.type != DisasmHeuristics::FindingType::OverlappingInstruction)
                continue;
            char text[MAX_DISASM_BUFFER * 8] = "?";
            if(finding.address >= mBase && finding.address - mBase < mSize &&
               zydis.Disassemble(finding.address, mData + (finding.address - mBase)))
                strncpy_s(text, sizeof(text), zydis.InstructionText().c_str(), _TRUNCATE);
            dprintf("[heuristics] verbose %s 0x%p: %s (%s)\n", DisasmHeuristics::FindingTypeName(finding.type),
                    reinterpret_cast<void*>(finding.address), text, finding.detail.c_str());
            if(finding.related != 0)
            {
                char related[MAX_DISASM_BUFFER * 8] = "?";
                if(finding.related >= mBase && finding.related - mBase < mSize &&
                   zydis.Disassemble(finding.related, mData + (finding.related - mBase)))
                    strncpy_s(related, sizeof(related), zydis.InstructionText().c_str(), _TRUNCATE);
                dprintf("[heuristics]   related 0x%p: %s\n",
                        reinterpret_cast<void*>(finding.related), related);
            }
            // A short linear window after the finding to review the context.
            DisasmHeuristics::Address cursor = finding.address;
            for(int line = 0; line < 8 && cursor >= mBase && cursor - mBase < mSize; line++)
            {
                if(!zydis.Disassemble(cursor, mData + (cursor - mBase)))
                    break;
                dprintf("[heuristics]   +0x%02X %s\n", unsigned(cursor - finding.address),
                        zydis.InstructionText().c_str());
                cursor += zydis.Size();
            }
            dumped++;
        }
    }
}

void HeuristicsAnalysis::Analyse()
{
    char moduleName[256] = "";
    if(mBase)
        ModNameFromAddr(mBase, moduleName, true);
    AnalysisProfiler::Session session("HeuristicsAnalysis::Analyse", mBase, mSize, moduleName);

    {
        AnalysisProfiler::Zone zone("heuristics::layout");
        collectLayout();
    }

    std::vector<DisasmHeuristics::Address> anchors;
    {
        AnalysisProfiler::Zone zone("heuristics::anchors");
        collectAnchors(anchors);
    }

    DisasmHeuristics::Options options;
    options.detectDeadCode = true;
    options.detectObfuscation = true;
    options.scanDataPointers = mUseDataPointers;
    options.followJumpTables = true;

    DisasmHeuristics::Engine engine(mData, mSize, mBase, mLayout, options);
    {
        AnalysisProfiler::Zone zone("heuristics::engine");
        mResult = engine.Analyze(anchors);
    }

    AnalysisProfiler::add("heuristics_anchors", mResult.stats.anchors);
    AnalysisProfiler::add("heuristics_weak_anchors", mResult.stats.weakAnchors);
    AnalysisProfiler::add("heuristics_reachable_instructions", mResult.stats.reachableInstructions);
    AnalysisProfiler::add("heuristics_dead_regions", mResult.stats.deadRegions);
    AnalysisProfiler::add("heuristics_dead_bytes", mResult.stats.deadBytes);
    AnalysisProfiler::add("heuristics_findings", mResult.stats.findings);
    printSummary();

    session.end();
}

void HeuristicsAnalysis::SetMarkers()
{
    if(!mApplyMarkers)
        return;

    DbCallbackBatcher batcher;
    const size_t maxMarkers = 10000;
    size_t markers = 0;

    for(const auto & region : mResult.regions)
    {
        if(markers >= maxMarkers)
            break;
        if(region.kind == DisasmHeuristics::RegionKind::DeadCode)
        {
            const auto label = StringUtils::sprintf("dead_code_%llX",
                                                    static_cast<unsigned long long>(region.start - mBase));
            LabelSet(region.start, label.c_str(), false, false);
            const auto comment = StringUtils::sprintf("dead code (heuristic: score %.2f, %u insn): %s",
                                                      region.confidence, region.instructionCount, region.reason.c_str());
            CommentSet(region.start, comment.c_str(), false);
            markers++;
        }
        else if(region.kind == DisasmHeuristics::RegionKind::Junk)
        {
            const auto label = StringUtils::sprintf("junk_%llX",
                                                    static_cast<unsigned long long>(region.start - mBase));
            LabelSet(region.start, label.c_str(), false, false);
            CommentSet(region.start, "junk bytes skipped by an unconditional jump (anti-disassembly heuristic)", false);
            markers++;
        }
        else if(region.kind == DisasmHeuristics::RegionKind::Overlap)
        {
            CommentSet(region.start, "overlapping instruction (a branch target points inside another instruction)", false);
            markers++;
        }
    }

    for(const auto & finding : mResult.findings)
    {
        if(markers >= maxMarkers)
            break;
        const char* text = nullptr;
        switch(finding.type)
        {
        case DisasmHeuristics::FindingType::OpaquePredicateTaken:
            text = "obfuscation: opaque predicate, branch is always taken";
            break;
        case DisasmHeuristics::FindingType::OpaquePredicateNotTaken:
            text = "obfuscation: opaque predicate, branch is never taken";
            break;
        case DisasmHeuristics::FindingType::CallPopGetPc:
            text = "obfuscation: call/pop obtains the instruction pointer";
            break;
        case DisasmHeuristics::FindingType::PushRet:
            text = "obfuscation: push/ret control transfer";
            break;
        case DisasmHeuristics::FindingType::DeadStore:
            text = "heuristics: dead store (register is overwritten before it is read)";
            break;
        case DisasmHeuristics::FindingType::OverlappingInstruction:
            text = "heuristics: overlapping instruction";
            break;
        case DisasmHeuristics::FindingType::JumpOverJunk:
            text = "heuristics: unconditional jump over junk bytes";
            break;
        case DisasmHeuristics::FindingType::UselessInstruction:
            text = "obfuscation: useless identity instruction";
            break;
        case DisasmHeuristics::FindingType::JumpToNext:
            text = "obfuscation: trivial jump to the following instruction";
            break;
        default:
            break;
        }
        if(text != nullptr)
        {
            CommentSet(finding.address, text, false);
            markers++;
        }
    }

    dprintf("[heuristics] markers: %zu labels/comments written\n", markers);
}
