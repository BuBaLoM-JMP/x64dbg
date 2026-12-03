#include "controlflowanalysis.h"
#include "console.h"
#include "module.h"
#include "TitanEngine/TitanEngine.h"
#include "memory.h"
#include "function.h"
#include "database_cb_batcher.h"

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
    AnalysisProfiler::add("parents", mParentMap.size());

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
    auto bSkipFilling = false;
    for(duint i = 0; i < mSize;)
    {
        auto addr = mBase + i;
        if(mZydis.Decode(addr, translateAddr(addr), MAX_DISASM_BUFFER))
        {
            mDecodedStarts++;
            const auto size = mZydis.Size();
            mInstrCache[i] = uint8_t((std::min<size_t>(size, 15) << 4));

            // Classify the instruction for the basic block walk first. This must
            // not depend on the sweep's skip-filling state: BasicBlocks analyses
            // every instruction independently, and the first instruction that
            // ends a filling region can itself be a branch.
            uint8_t cacheKind = 0;
            CachedBranch branchInfo{ 0, 0, 0 };
            if(mZydis.IsRet())
                cacheKind = CachedRet;
            else if(mZydis.IsJump() || mZydis.IsLoop())
            {
                cacheKind = CachedJump;
                branchInfo.dest1 = getReferenceOperand();
                branchInfo.dest2 = mZydis.GetId() != ZYDIS_MNEMONIC_JMP ? addr + size : 0;
                branchInfo.kind = CachedJump;
                mBranchCache.emplace(addr, branchInfo);
            }
            else if(mZydis.IsCall())
                cacheKind = CachedCall;
            if(mZydis.IsFilling())
                cacheKind |= CachedFilling;
            mInstrCache[i] |= cacheKind;

            // Original linear sweep side effects (unchanged order/semantics).
            if(bSkipFilling) //handle filling skip mode
            {
                if(!mZydis.IsFilling()) //do nothing until the filling stopped
                {
                    bSkipFilling = false;
                    mBlockStarts.insert(addr);
                }
            }
            else if(mZydis.IsRet()) //RET breaks control flow
            {
                bSkipFilling = true; //skip INT3/NOP/whatever filling bytes (those are not part of the control flow)
            }
            else if(mZydis.IsJump() || mZydis.IsLoop()) //branches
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
            else if(mZydis.IsCall())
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
    }
}

void ControlFlowAnalysis::BasicBlocks()
{
    // Diagnostic switch: recreate the historical behaviour (decode every
    // instruction again) to A/B compare the decode cache.
    const bool legacyWalk = AnalysisProfiler::environment("X64DBG_ANALYSIS_LEGACY_WALK")[0] != '\0';
    const bool verifyWalk = AnalysisProfiler::environment("X64DBG_ANALYSIS_VERIFY_WALK")[0] != '\0';
    mBlocks.reserve(mBlockStarts.size());
    mParentMap.reserve(mBlockStarts.size());
    for(auto i = mBlockStarts.begin(); i != mBlockStarts.end(); ++i)
    {
        auto start = *i;
        if(!inRange(start))
            continue;
        auto nextStart = mBase + mSize;
        auto next = std::next(i);
        if(next != mBlockStarts.end())
            nextStart = *next;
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
    mBlockStarts.clear();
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

void ControlFlowAnalysis::Functions()
{
    typedef std::pair<BasicBlock*, const UintSet*> DelayedBlock;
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
    dprintf("%d/%u unreferenced blocks\n", unreferencedCount, DWORD(mBlocks.size()));
    dprintf("%u functions found!\n", DWORD(mFunctions.size()));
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
    if(mBlocks.find(block.start) != mBlocks.end())
        DebugBreak();
    mBlocks[block.start] = block;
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
    auto found = mParentMap.find(child);
    if(found == mParentMap.end())
    {
        UintSet parents;
        parents.insert(parent);
        mParentMap[child] = parents;
    }
    else
        found->second.insert(parent);
}

const ControlFlowAnalysis::UintSet* ControlFlowAnalysis::findParents(duint child) const
{
    if(!child)
        return nullptr;
    auto found = mParentMap.find(child);
    return found != mParentMap.end() ? &found->second : nullptr;
}

duint ControlFlowAnalysis::findFunctionStart(const BasicBlock* block, const UintSet* parents) const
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
