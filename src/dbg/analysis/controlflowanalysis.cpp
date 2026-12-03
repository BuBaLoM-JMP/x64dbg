#include "controlflowanalysis.h"
#include "console.h"
#include "module.h"
#include "TitanEngine/TitanEngine.h"
#include "memory.h"
#include "function.h"
#include "database_cb_batcher.h"

#include <algorithm>
#include <cstdint>
#include <utility>
#include <intrin.h>

namespace
{
    // Cheap timestamp for the sampled instrumentation of the linear sweep. Only
    // read when the profiler is enabled, so the normal path is not affected.
    inline uint64_t sampleTsc()
    {
        return __rdtsc();
    }
}

ControlFlowAnalysis::ControlFlowAnalysis(duint base, duint size, bool exceptionDirectory)
    : Analysis(base, size)
{
#ifdef _WIN64
    SHARED_ACQUIRE(LockModules);

    auto modInfo = ModInfoFromAddr(base);
    if(modInfo == nullptr)
        return;

    mModuleBase = modInfo->base;

    if(exceptionDirectory)
    {
        mRuntimeFunctions = modInfo->runtimeFunctions;
    }
#endif //_WIN64
}

void ControlFlowAnalysis::Analyse()
{
    char moduleName[256] = "";
    if(mBase)
        ModNameFromAddr(mBase, moduleName, true);
    AnalysisProfiler::Session session("ControlFlowAnalysis::Analyse", mBase, mSize, moduleName);

    dputs("Starting analysis...");
    auto ticks = GetTickCount();

    {
        AnalysisProfiler::Zone zone("BasicBlockStarts");
        BasicBlockStarts();
    }
    dprintf("Basic block starts in %ums!\n", GetTickCount() - ticks);
    ticks = GetTickCount();

    {
        AnalysisProfiler::Zone zone("BasicBlocks");
        BasicBlocks();
    }
    dprintf("Basic blocks in %ums!\n", GetTickCount() - ticks);
    ticks = GetTickCount();

    {
        AnalysisProfiler::Zone zone("Functions");
        Functions();
    }
    dprintf("Functions in %ums!\n", GetTickCount() - ticks);
    ticks = GetTickCount();

    {
        AnalysisProfiler::Zone zone("FunctionRanges");
        FunctionRanges();
    }
    dprintf("Function ranges in %ums!\n", GetTickCount() - ticks);

    AnalysisProfiler::add("instructions_decoded_starts", mDecodedStarts);
    AnalysisProfiler::add("instructions_decoded_blocks", mDecodedBlocks);
    AnalysisProfiler::add("decode_failures", mDecodeFailures);
    AnalysisProfiler::add("block_starts", mBlocks.size());
    AnalysisProfiler::add("functions", mFunctions.size());
    AnalysisProfiler::add("function_ranges", mFunctionRanges.size());
    AnalysisProfiler::add("parents", mParentCount);

    dprintf("Analysis finished!\n");
    session.end();
}

void ControlFlowAnalysis::SetMarkers()
{
    AnalysisProfiler::Session session("ControlFlowAnalysis::SetMarkers", mBase, mSize, nullptr);
    DbCallbackBatcher batcher;

    {
        AnalysisProfiler::Zone zone("database");
        FunctionDelRange(mBase, mBase + mSize - 1, false);
        auto size = mFunctionRanges.size();
        for(auto i = size - 1; i != -1; i--)
        {
            const auto & range = mFunctionRanges[i];
            FunctionAdd(range.first, range.second, false);
        }
        AnalysisProfiler::add("functions_added", size);
    }
    /*dprintf("digraph ControlFlow {\n");
    int i = 0;
    std::map<duint, int> nodeMap;
    for(const auto & it : mBlocks)
    {
        const auto & block = it.second;
        nodeMap.insert({ block.start, i });
        dprintf("    node%u [label=\"s=%p, e=%p, f=%p\"];\n", i, block.start, block.end, block.function);
        i++;
    }
    for(auto it : mBlocks)
    {
        const auto & block = it.second;
        int startNode = nodeMap[block.start];
        if(block.left)
        {
            if(nodeMap.count(block.left))
                dprintf("    node%u -> node%u;\n", startNode, nodeMap[block.left]);
        }
        else
        {
            dprintf("    node%u [shape=point];\n", i);
            dprintf("    node%u -> node%u;\n", startNode, i);
            i++;
        }
        if(block.right)
        {
            if(nodeMap.count(block.right))
                dprintf("    node%u -> node%u;\n", startNode, nodeMap[block.right]);
        }
        else
        {
            dprintf("    node%u [shape=point];\n", i);
            dprintf("    node%u -> node%u;\n", startNode, i);
            i++;
        }
    }
    dprintf("}\n");*/
}

void ControlFlowAnalysis::BasicBlockStarts()
{
    mBlockStarts.insert(mBase);
    mInstrCache.assign(mSize, 0);
    // NOTE: mBlockStarts/mFunctionStarts are deliberately not reserved: the
    // bucket count of the unordered containers decides the iteration order, and
    // BasicBlocks derives the "next start" from that order. Reserving changes
    // analysis results, so the historical growth pattern is kept on purpose.
    mBranchCache.reserve(mSize / 16);

    // Sampled timing (one instruction out of SampleRate): shows how much of the
    // linear sweep is the Zydis call and how much is everything else. The
    // counters are only written when the profiler is enabled.
    constexpr uint32_t SampleRate = 16;
    const bool sample = AnalysisProfiler::enabled();
    uint64_t sampledDecodeTicks = 0;
    uint64_t sampledTotalTicks = 0;
    uint64_t sampledInstructions = 0;
    uint32_t sampleCounter = 0;

    auto bSkipFilling = false;
    for(duint i = 0; i < mSize;)
    {
        auto addr = mBase + i;
        const bool timed = sample && ((sampleCounter++ & (SampleRate - 1)) == 0);
        const uint64_t sampleStart = timed ? sampleTsc() : 0;
        const bool decoded = mZydis.Decode(addr, translateAddr(addr), MAX_DISASM_BUFFER);
        const uint64_t decodeEnd = timed ? sampleTsc() : 0;
        if(decoded)
        {
            mDecodedStarts++;
            const auto size = mZydis.Size();

            // Classify the instruction for the basic block walk first. This must
            // not depend on the sweep's skip-filling state: BasicBlocks analyses
            // every instruction independently, and the first instruction that
            // ends a filling region can itself be a branch.
            // The predicates are pure, so they are evaluated once (the wrapper
            // walks a large mnemonic switch for every call).
            const bool isRet = mZydis.IsRet();
            const bool isBranch = mZydis.IsJump() || mZydis.IsLoop();
            const bool isCall = !isRet && !isBranch && mZydis.IsCall();
            const bool isFilling = mZydis.IsFilling();
            uint8_t cacheKind = 0;
            CachedBranch branchInfo{ 0, 0, 0 };
            if(isRet)
                cacheKind = CachedRet;
            else if(isBranch)
            {
                cacheKind = CachedJump;
                branchInfo.dest1 = getReferenceOperand();
                branchInfo.dest2 = mZydis.GetId() != ZYDIS_MNEMONIC_JMP ? addr + size : 0;
                branchInfo.kind = CachedJump;
                mBranchCache.emplace(addr, branchInfo);
            }
            else if(isCall)
                cacheKind = CachedCall;
            if(isFilling)
                cacheKind |= CachedFilling;
            // One store per instruction: the low nibble carries the flags the
            // basic block walk needs, the high nibble the instruction length.
            mInstrCache[i] = uint8_t((std::min<size_t>(size, 15) << 4) | cacheKind);

            // Original linear sweep side effects (unchanged order/semantics).
            if(bSkipFilling) //handle filling skip mode
            {
                if(!isFilling) //do nothing until the filling stopped
                {
                    bSkipFilling = false;
                    mBlockStarts.insert(addr);
                }
            }
            else if(isRet) //RET breaks control flow
            {
                bSkipFilling = true; //skip INT3/NOP/whatever filling bytes (those are not part of the control flow)
            }
            else if(isBranch) //branches
            {
                auto dest1 = branchInfo.dest1;
                duint dest2 = branchInfo.dest2;

                if(!dest1 && !dest2) //TODO: better code for this (make sure absolutely no filling is inserted)
                    bSkipFilling = true;
                if(dest1)
                    mBlockStarts.insert(dest1);
                if(dest2)
                    mBlockStarts.insert(dest2);
            }
            else if(isCall)
            {
                auto dest1 = getReferenceOperand();
                if(dest1)
                {
                    mBlockStarts.insert(dest1);
                    mFunctionStarts.insert(dest1);
                }
            }
            else
            {
                auto dest1 = getReferenceOperand();
                if(dest1)
                    mBlockStarts.insert(dest1);
            }
            i += size;
        }
        else
        {
            mDecodeFailures++;
            i++;
        }
        if(timed)
        {
            const uint64_t now = sampleTsc();
            sampledDecodeTicks += decodeEnd - sampleStart;
            sampledTotalTicks += now - sampleStart;
            sampledInstructions++;
        }
    }

    if(sampledInstructions)
    {
        AnalysisProfiler::add("sweep_sampled_instructions", sampledInstructions);
        AnalysisProfiler::add("sweep_sampled_decode_share_ppm", sampledDecodeTicks * 1000000 / sampledTotalTicks);
        AnalysisProfiler::add("sweep_sampled_rest_share_ppm", (sampledTotalTicks - sampledDecodeTicks) * 1000000 / sampledTotalTicks);
    }
}

void ControlFlowAnalysis::BasicBlocks()
{
    // Diagnostic switch: recreate the historical behaviour (decode every
    // instruction again) to A/B compare the decode cache.
    const bool legacyWalk = AnalysisProfiler::environment("X64DBG_ANALYSIS_LEGACY_WALK")[0] != '\0';
    const bool verifyWalk = AnalysisProfiler::environment("X64DBG_ANALYSIS_VERIFY_WALK")[0] != '\0';
    // The per-child parent map is only needed by the diagnostic and legacy
    // Functions() paths; the default path consumes the flat edge list.
    mBuildParentMap = AnalysisProfiler::environment("X64DBG_ANALYSIS_LEGACY_FUNCS")[0] != '\0' ||
                      AnalysisProfiler::environment("X64DBG_ANALYSIS_VERIFY_FUNCS")[0] != '\0';
    mBlocks.reserve(mBlockStarts.size());
    mEdges.reserve(mBlockStarts.size());
    if(mBuildParentMap)
        mParentMap.reserve(mBlockStarts.size());
    // Snapshot the block starts in iteration order. The walk needs the "next"
    // start for every block: taking it from a flat copy avoids chasing hash nodes
    // for both the iterator increment and std::next(), and the order stays
    // exactly the one the hash set produced (it decides the analysis result).
    std::vector<duint> blockOrder;
    blockOrder.reserve(mBlockStarts.size());
    for(auto start : mBlockStarts)
        blockOrder.push_back(start);
    mBlockStarts.clear();

    for(size_t blockIndex = 0; blockIndex < blockOrder.size(); blockIndex++)
    {
        auto start = blockOrder[blockIndex];
        if(!inRange(start))
            continue;
        auto nextStart = mBase + mSize;
        if(blockIndex + 1 < blockOrder.size())
            nextStart = blockOrder[blockIndex + 1];
        for(duint addr = start, prevaddr; addr < mBase + mSize;)
        {
            prevaddr = addr;
            // Consume the decode cache from BasicBlockStarts. Addresses the
            // linear sweep never reached (e.g. a branch into a data region) are
            // decoded on demand.
            size_t size = 0;
            uint8_t kind = 0;
            if(!legacyWalk && addr >= mBase && addr - mBase < mSize)
            {
                const auto offset = size_t(addr - mBase);
                const auto packed = mInstrCache[offset];
                size = size_t(packed >> 4);
                kind = uint8_t(packed & 0xF);
            }
            if(!size)
            {
                if(mZydis.Decode(addr, translateAddr(addr), MAX_DISASM_BUFFER))
                {
                    mDecodedBlocks++;
                    size = mZydis.Size();
                    kind = mZydis.IsRet() ? CachedRet : (mZydis.IsJump() || mZydis.IsLoop()) ? CachedJump : 0;
                    if(!legacyWalk && addr >= mBase && addr - mBase < mSize)
                    {
                        const auto offset = size_t(addr - mBase);
                        mInstrCache[offset] = uint8_t((std::min<size_t>(size, 15) << 4) | (kind & 0xF));
                    }
                }
            }
            if(size)
            {
                if(kind & CachedRet)
                {
                    insertBlock(BasicBlock(start, addr, 0, 0)); //leaf block
                    break;
                }
                else if(kind & CachedJump)
                {
                    duint dest1 = 0, dest2 = 0;
                    auto cached = mBranchCache.find(addr);
                    if(cached != mBranchCache.end())
                    {
                        dest1 = cached->second.dest1;
                        dest2 = cached->second.dest2;
                        if(verifyWalk)
                        {
                            // Diagnostic: the cached branch information must match a
                            // fresh decode of the same bytes.
                            if(mZydis.Decode(addr, translateAddr(addr), MAX_DISASM_BUFFER))
                            {
                                auto checkDest1 = getReferenceOperand();
                                auto checkDest2 = mZydis.GetId() != ZYDIS_MNEMONIC_JMP ? addr + mZydis.Size() : 0;
                                if(checkDest1 != dest1 || checkDest2 != dest2)
                                    dprintf("walk mismatch %p: cache %p/%p decode %p/%p\n", addr, dest1, dest2, checkDest1, checkDest2);
                            }
                        }
                    }
                    else
                    {
                        mZydis.Decode(addr, translateAddr(addr), MAX_DISASM_BUFFER);
                        dest1 = getReferenceOperand();
                        dest2 = mZydis.GetId() != ZYDIS_MNEMONIC_JMP ? addr + mZydis.Size() : 0;
                    }
                    insertBlock(BasicBlock(start, addr, dest1, dest2));
                    insertParent(dest1, start);
                    insertParent(dest2, start);
                    break;
                }
                addr += size;
            }
            else
                addr++;
            if(addr == nextStart) //special case handling overlapping blocks
            {
                insertBlock(BasicBlock(start, prevaddr, 0, nextStart));
                insertParent(nextStart, start);
                break;
            }
        }
    }
    mInstrCache.clear();
    mInstrCache.shrink_to_fit();
    mBranchCache.clear();

#ifdef _WIN64
    auto count = 0;
    for(const auto & Function : mRuntimeFunctions)
    {
        auto funcAddr = mModuleBase + Function.BeginAddress;
        auto funcEnd = mModuleBase + Function.EndAddress;

        // If within limits...
        if(inRange(funcAddr) && inRange(funcEnd))
            mFunctionStarts.insert(funcAddr);
    };
    dprintf("%d functions from the exception directory...\n", (int)mRuntimeFunctions.size());
#endif // _WIN64

    dprintf("%d basic blocks, %d function starts detected...\n", int(mBlocks.size()), int(mFunctionStarts.size()));
}

namespace
{
    // Block index used by the dense implementation of Functions(). The value
    // means "this address is not one of the analysed block starts".
    const uint32_t NoBlock = 0xFFFFFFFFu;

    // Flat address -> dense block index table. Functions() resolves a block
    // address once per CFG edge and once per function start; chasing
    // unordered_map nodes for that is what dominates the pass, so the hot
    // lookups use an open-addressing table instead. The unordered_map still owns
    // the blocks and decides their iteration order, so the analysis result does
    // not change.
    class BlockIndex
    {
    public:
        // Sized for blockCount entries. Addresses are stored as RVAs (a module is
        // always smaller than 4 GB), so 32-bit keys halve the table footprint.
        void reset(duint base, duint size, size_t blockCount)
        {
            mBase = base;
            mSize = size;
            size_t capacity = 16;
            while(capacity < blockCount * 2)
                capacity <<= 1;
            mKeys.assign(capacity, 0);
            mValues.assign(capacity, NoBlock);
            mMask = capacity - 1;
        }

        void insert(duint address, uint32_t index)
        {
            const duint key = toKey(address);
            size_t slot = size_t(mix(key)) & mMask;
            while(mKeys[slot])
                slot = (slot + 1) & mMask;
            mKeys[slot] = uint32_t(key);
            mValues[slot] = index;
        }

        uint32_t find(duint address) const
        {
            const duint key = toKey(address);
            if(!key) //not a block start of the analysed module
                return NoBlock;
            size_t slot = size_t(mix(key)) & mMask;
            while(mKeys[slot])
            {
                if(mKeys[slot] == key)
                    return mValues[slot];
                slot = (slot + 1) & mMask;
            }
            return NoBlock;
        }

    private:
        duint toKey(duint address) const
        {
            if(address < mBase || address - mBase >= mSize)
                return 0; //0 never matches: a valid key is RVA + 1
            return (address - mBase) + 1;
        }

        static duint mix(duint key)
        {
            key ^= key >> 16;
            return key * duint(0x9E3779B1u);
        }

        duint mBase = 0;
        duint mSize = 0;
        std::vector<uint32_t> mKeys;
        std::vector<uint32_t> mValues;
        size_t mMask = 0;
    };

    // One block as seen by FunctionsDense(): contiguous storage plus the already
    // resolved edge endpoints, so the traversals never touch the hash maps again.
    struct ViewBlock
    {
        duint start;
        duint function;
        uint32_t left; //index into the view, NoBlock = no such block
        uint32_t right;
        uint32_t firstParent; //start of this block's parents in the edge array
        uint32_t parentCount;
        bool isFunctionStart;
        bool hasParents;
    };

    duint resolveFunctionStart(const std::vector<ViewBlock> & view, const std::vector<uint32_t> & edges, const ViewBlock & block)
    {
        if(block.function)
            return block.function;
        if(block.left != NoBlock && view[block.left].function)
            return view[block.left].function;
        if(block.right != NoBlock && view[block.right].function)
            return view[block.right].function;
        // Parents stay in insertion order, so the first parent with a known
        // function is the same one the hash set would have produced.
        for(uint32_t i = 0; i < block.parentCount; i++)
        {
            auto function = view[edges[block.firstParent + i]].function;
            if(function)
                return function;
        }
        return 0;
    }
}

void ControlFlowAnalysis::Functions()
{
    // Diagnostic switches: A/B against the historical implementation and a full
    // parity check of both inside one run (same process, same addresses).
    const bool legacy = AnalysisProfiler::environment("X64DBG_ANALYSIS_LEGACY_FUNCS")[0] != '\0';
    const bool verify = AnalysisProfiler::environment("X64DBG_ANALYSIS_VERIFY_FUNCS")[0] != '\0';
    if(legacy)
    {
        FunctionsLegacy();
        return;
    }
    FunctionsDense();
    if(verify)
        VerifyFunctions();
}

void ControlFlowAnalysis::FunctionsDense()
{
    std::vector<ViewBlock> view;
    std::vector<uint32_t> edges;
    std::vector<uint32_t> delayed;
    {
    AnalysisProfiler::Zone zone("Functions::prepare");
    const auto blockCount = mBlocks.size();
    //cannot index the blocks with 32 bits (or the module with 32-bit RVAs): keep the safe path
    if(blockCount >= NoBlock || mSize >= NoBlock)
    {
        //The historical implementation works on the per-child map, which is only
        //built on demand: recreate it from the edges collected by BasicBlocks.
        mParentMap.clear();
        mParentMap.reserve(mEdges.size());
        for(const auto & edge : mEdges)
            mParentMap[edge.first].push_back(edge.second);
        FunctionsLegacy();
        return;
    }

    view.resize(blockCount);
    std::vector<duint> leftAddresses(blockCount);
    std::vector<duint> rightAddresses(blockCount);
    BlockIndex index;
    index.reset(mBase, mSize, blockCount);
    size_t slot = 0;
    for(const auto & it : mBlocks)
    {
        auto & block = view[slot];
        block.start = it.first;
        block.function = 0;
        block.left = NoBlock;
        block.right = NoBlock;
        block.firstParent = 0;
        block.parentCount = 0;
        block.isFunctionStart = false;
        block.hasParents = false;
        leftAddresses[slot] = it.second.left;
        rightAddresses[slot] = it.second.right;
        index.insert(it.first, uint32_t(slot));
        slot++;
    }

    for(slot = 0; slot < blockCount; slot++)
    {
        view[slot].left = index.find(leftAddresses[slot]);
        // BasicBlock stores std::min(left, right) in both fields, so the second
        // lookup is only needed if that invariant ever changes.
        view[slot].right = leftAddresses[slot] == rightAddresses[slot] ? view[slot].left : index.find(rightAddresses[slot]);
    }
    leftAddresses.clear();
    leftAddresses.shrink_to_fit();
    rightAddresses.clear();
    rightAddresses.shrink_to_fit();

    // One lookup per function start instead of one per block: block starts are
    // ~100x more numerous than function starts.
    for(auto start : mFunctionStarts)
    {
        auto found = index.find(start);
        if(found != NoBlock)
            view[found].isFunctionStart = true;
    }

    // Parents as a CSR-style edge array (child -> contiguous parent indices).
    // The edges of one child keep their insertion order, which is what the
    // historical per-child container produced.
    std::vector<uint32_t> cursor(blockCount, 0);
    std::vector<uint32_t> resolvedChild(mEdges.size());
    std::unordered_set<duint> outsideChildren;
    uint32_t edgeCount = 0;
    for(size_t i = 0; i < mEdges.size(); i++)
    {
        auto child = index.find(mEdges[i].first);
        resolvedChild[i] = child;
        if(child == NoBlock)
        {
            outsideChildren.insert(mEdges[i].first); //branch target outside the analysed range
            continue;
        }
        view[child].hasParents = true;
        cursor[child]++;
        edgeCount++;
    }
    edges.resize(edgeCount);
    uint32_t offset = 0;
    for(size_t i = 0; i < blockCount; i++)
    {
        view[i].firstParent = offset;
        offset += cursor[i];
        cursor[i] = view[i].firstParent;
    }
    for(size_t i = 0; i < mEdges.size(); i++)
    {
        auto child = resolvedChild[i];
        if(child == NoBlock)
            continue;
        auto parent = index.find(mEdges[i].second);
        if(parent != NoBlock)
            edges[cursor[child]++] = parent;
    }
    resolvedChild.clear();
    resolvedChild.shrink_to_fit();
    // Profiler counter: distinct children with incoming edges (analysed blocks
    // plus branch targets that fall outside the analysed range).
    mParentCount = outsideChildren.size();
    for(size_t i = 0; i < blockCount; i++)
    {
        view[i].parentCount = cursor[i] - view[i].firstParent;
        if(view[i].hasParents)
            mParentCount++;
    }
    }

    {
    AnalysisProfiler::Zone zone("Functions::classify");
    delayed.reserve(view.size() / 4);
    for(size_t i = 0; i < view.size(); i++)
    {
        auto & block = view[i];
        if(block.function)
        {
            DebugBreak(); //this should not happen
            continue;
        }
        if(!block.hasParents || block.isFunctionStart) //no parents = function start
        {
            block.function = block.start;
            // Only iterated later (function ranges), so a flat vector avoids
            // one hash set allocation per function.
            auto & functionBlocks = mFunctions[block.start];
            functionBlocks.reserve(16);
            functionBlocks.push_back(block.start);
        }
        else //in function
        {
            auto function = resolveFunctionStart(view, edges, block);
            if(!function) //this happens with loops / unreferenced blocks sometimes
                delayed.push_back(uint32_t(i));
            else
                block.function = function;
        }
    }
    }

    auto delayedCount = int(delayed.size());
    dprintf("%d/%d delayed blocks...\n", delayedCount, int(view.size()));
    auto resolved = 0;
    {
        AnalysisProfiler::Zone zone("Functions::delayed");
        for(auto i : delayed)
        {
            auto & block = view[i];
            auto function = resolveFunctionStart(view, edges, block);
            if(!function)
                continue;
            block.function = function;
            resolved++;
        }
    }
    dprintf("%d/%d delayed blocks resolved (%d/%d still left, probably unreferenced functions)\n", resolved, delayedCount, delayedCount - resolved, int(view.size()));
    auto unreferencedCount = 0;
    {
        AnalysisProfiler::Zone zone("Functions::invert");
        for(const auto & block : view)
        {
            auto found = mFunctions.find(block.function);
            if(found == mFunctions.end()) //unreferenced block
            {
                unreferencedCount++;
                continue;
            }
            found->second.push_back(block.start);
        }
    }
    dprintf("%d/%u unreferenced blocks\n", unreferencedCount, DWORD(view.size()));
    dprintf("%u functions found!\n", DWORD(mFunctions.size()));
}

void ControlFlowAnalysis::FunctionsLegacy(bool quiet)
{
    mParentCount = mParentMap.size();
    typedef std::pair<BasicBlock*, const UintList*> DelayedBlock;
    std::vector<DelayedBlock> delayedBlocks;
    {
    AnalysisProfiler::Zone zone("Functions::classify");
    for(auto & it : mBlocks)
    {
        auto block = &it.second;
        auto parents = findParents(block->start);
        if(!block->function)
        {
            if(!parents || mFunctionStarts.count(block->start)) //no parents = function start
            {
                auto functionStart = block->start;
                block->function = functionStart;
                // Only iterated later (function ranges), so a flat vector avoids
                // one hash set allocation per function.
                auto & functionBlocks = mFunctions[functionStart];
                functionBlocks.reserve(16);
                functionBlocks.push_back(functionStart);
            }
            else //in function
            {
                auto function = findFunctionStart(block, parents);
                if(!function) //this happens with loops / unreferenced blocks sometimes
                    delayedBlocks.emplace_back(block, parents);
                else
                    block->function = function;
            }
        }
        else
            DebugBreak(); //this should not happen
    }
    }
    auto delayedCount = int(delayedBlocks.size());
    if(!quiet)
        dprintf("%d/%d delayed blocks...\n", delayedCount, int(mBlocks.size()));
    auto resolved = 0;
    {
        AnalysisProfiler::Zone zone("Functions::delayed");
    for(auto & delayedBlock : delayedBlocks)
    {
        auto block = delayedBlock.first;
        auto parents = delayedBlock.second;
        auto function = findFunctionStart(block, parents);
        if(!function)
        {
            continue;
            /*dprintf("unresolved block %s\n", blockToString(block).c_str());
            if(parents)
            {
                dprintf("parents:\n");
                for(auto parent : *parents)
                    dprintf("  %s\n", blockToString(findBlock(parent)).c_str());
            }
            else
                dprintf("parents: null");
            dprintf("left: %s\n", blockToString(findBlock(block->left)).c_str());
            dprintf("right: %s\n", blockToString(findBlock(block->right)).c_str());
            return;*/
        }
        block->function = function;
        resolved++;
    }
    }
    if(!quiet)
        dprintf("%d/%d delayed blocks resolved (%d/%d still left, probably unreferenced functions)\n", resolved, delayedCount, delayedCount - resolved, int(mBlocks.size()));
    auto unreferencedCount = 0;
    {
        AnalysisProfiler::Zone zone("Functions::invert");
    for(const auto & block : mBlocks)
    {
        auto found = mFunctions.find(block.second.function);
        if(found == mFunctions.end()) //unreferenced block
        {
            unreferencedCount++;
            continue;
        }
        found->second.push_back(block.second.start);
    }
    }
    if(!quiet)
    {
        dprintf("%d/%u unreferenced blocks\n", unreferencedCount, DWORD(mBlocks.size()));
        dprintf("%u functions found!\n", DWORD(mFunctions.size()));
    }
}

void ControlFlowAnalysis::VerifyFunctions()
{
    // Both implementations ran on the same module in the same process: their
    // complete output must be identical (function start -> block starts).
    std::unordered_map<duint, std::vector<duint>> denseFunctions;
    denseFunctions.swap(mFunctions);

    for(auto & it : mBlocks)
        it.second.function = 0;
    FunctionsLegacy(true); //quiet, the dense counters were already printed

    size_t functionMismatches = 0;
    size_t blockMismatches = 0;
    if(denseFunctions.size() != mFunctions.size())
        functionMismatches++;
    for(const auto & dense : denseFunctions)
    {
        auto legacy = mFunctions.find(dense.first);
        if(legacy == mFunctions.end())
        {
            functionMismatches++;
            continue;
        }
        if(dense.second.size() != legacy->second.size() ||
           !std::equal(dense.second.begin(), dense.second.end(), legacy->second.begin()))
            blockMismatches++;
    }
    for(const auto & legacy : mFunctions)
    {
        if(denseFunctions.find(legacy.first) == denseFunctions.end())
            functionMismatches++;
    }

    dprintf("verify functions: %u functions, mismatching functions=%u blocks=%u\n",
            DWORD(mFunctions.size()), DWORD(functionMismatches), DWORD(blockMismatches));
    AnalysisProfiler::add("verify_funcs_functions", mFunctions.size());
    AnalysisProfiler::add("verify_funcs_function_mismatches", functionMismatches);
    AnalysisProfiler::add("verify_funcs_block_mismatches", blockMismatches);

    mFunctions.swap(denseFunctions); //keep the dense result
}

void ControlFlowAnalysis::FunctionRanges()
{
    //iterate over the functions and then find the deepest block = function end
    for(const auto & function : mFunctions)
    {
        auto start = function.first;
        auto end = start;
        for(auto blockstart : function.second)
        {
            auto block = findBlock(blockstart);
            if(!block)
                __debugbreak(); //this shouldn't happen
            if(block->end > end)
                end = block->end;
        }
        mFunctionRanges.push_back({ start, end });
    }
}

void ControlFlowAnalysis::insertBlock(const BasicBlock & block)
{
    auto result = mBlocks.emplace(block.start, block);
    if(!result.second)
    {
        DebugBreak();
        result.first->second = block;
    }
}

const ControlFlowAnalysis::BasicBlock* ControlFlowAnalysis::findBlock(duint start) const
{
    if(!start)
        return nullptr;
    auto found = mBlocks.find(start);
    return found != mBlocks.end() ? &found->second : nullptr;
}

void ControlFlowAnalysis::insertParent(duint child, duint parent)
{
    if(!child || !parent)
        return;
    // Flat edge list instead of a per-child container: this runs once per CFG
    // edge (hundreds of thousands of times for a large module) and the per-child
    // hash set allocated one node per edge. Functions() groups the edges once.
    mEdges.emplace_back(child, parent);
    if(mBuildParentMap) //diagnostic/legacy paths want the per-child view right away
        mParentMap[child].push_back(parent);
}

const ControlFlowAnalysis::UintList* ControlFlowAnalysis::findParents(duint child) const
{
    if(!child)
        return nullptr;
    auto found = mParentMap.find(child);
    return found != mParentMap.end() ? &found->second : nullptr;
}

duint ControlFlowAnalysis::findFunctionStart(const BasicBlock* block, const UintList* parents) const
{
    if(!block)
        return 0;
    if(block->function)
        return block->function;
    auto left = findBlock(block->left);
    if(left && left->function)
        return left->function;
    auto right = findBlock(block->right);
    if(right && right->function)
        return right->function;
    for(auto start : *parents)
    {
        auto parent = findBlock(start);
        if(parent->function)
            return parent->function;
    }
    return 0;
}

String ControlFlowAnalysis::blockToString(const BasicBlock* block)
{
    if(!block)
        return String("null");
    return block->toString();
}

duint ControlFlowAnalysis::getReferenceOperand() const
{
    for(auto i = 0; i < mZydis.OpCount(); i++)
    {
        const auto & op = mZydis[i];
        if(op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
        {
            auto dest = duint(op.imm.value.u);
            if(inRange(dest))
                return dest;
        }
        else if(op.type == ZYDIS_OPERAND_TYPE_MEMORY)
        {
            auto dest = duint(op.mem.disp.value);
            if(op.mem.base == ZYDIS_REGISTER_RIP) //rip-relative
                dest += (duint)mZydis.Address() + mZydis.Size();
            if(inRange(dest))
                return dest;
        }
    }
    return 0;
}
