#include "advancedanalysis.h"
#include <queue>
#include "analysis_profiler.h"
#include "console.h"
#include "filehelper.h"
#include "function.h"
#include "module.h"
#include "xrefs.h"
#include "encodemap.h"
#include "database_cb_batcher.h"

AdvancedAnalysis::AdvancedAnalysis(duint base, duint size, bool dump)
    : Analysis(base, size),
      mDump(dump)
{
    mEncMap = new uint8_t[size];
    memset(mEncMap, 0, size);
}

AdvancedAnalysis::~AdvancedAnalysis()
{
    delete[] mEncMap;
}

void AdvancedAnalysis::Analyse()
{
    char moduleName[256] = "";
    if(mBase)
        ModNameFromAddr(mBase, moduleName, true);
    AnalysisProfiler::Session session("AdvancedAnalysis::Analyse", mBase, mSize, moduleName);

    {
        AnalysisProfiler::Zone zone("AdvancedAnalysis::linearXrefPass");
        linearXrefPass();
    }
    {
        AnalysisProfiler::Zone zone("AdvancedAnalysis::findEntryPoints");
        findEntryPoints();
    }
    mInstrCache.assign(mSize, 0);
    mBranchCache.clear();
    mBranchCache.reserve(mSize / 16);
    {
        AnalysisProfiler::Zone zone("AdvancedAnalysis::analyzeCandidates1");
        analyzeCandidateFunctions(true);
    }
    {
        AnalysisProfiler::Zone zone("AdvancedAnalysis::findFuzzyEntryPoints");
        findFuzzyEntryPoints();
    }
    {
        AnalysisProfiler::Zone zone("AdvancedAnalysis::analyzeCandidates2");
        analyzeCandidateFunctions(true);
    }
    {
        AnalysisProfiler::Zone zone("AdvancedAnalysis::findInvalidXrefs");
        findInvalidXrefs();
    }
    {
        AnalysisProfiler::Zone zone("AdvancedAnalysis::writeDataXrefs");
        writeDataXrefs();
    }
    AnalysisProfiler::add("xrefs", mXrefs.size());
    AnalysisProfiler::add("functions", mFunctions.size());
    AnalysisProfiler::add("entry_points", mEntryPoints.size());
    session.end();
}

void AdvancedAnalysis::SetMarkers()
{
    AnalysisProfiler::Session session("AdvancedAnalysis::SetMarkers", mBase, mSize, nullptr);
    DbCallbackBatcher batcher;

    if(mDump)
        for(const auto & function : mFunctions)
            FileHelper::WriteAllText(StringUtils::sprintf("cfgraph_%p.dot", function.entryPoint), function.ToDot());

    {
        AnalysisProfiler::Zone zone("AdvancedAnalysis::encmap");
        duint encMapSize;
        uint8_t* buffer = (uint8_t*)EncodeMapGetBuffer(mBase, &encMapSize, true);
        if(buffer != nullptr)
        {
            // The stored map can be larger than this module (loaded from a
            // database written for a bigger segment): never read past
            // mEncMap, which is exactly mSize bytes.
            const duint copySize = std::min(encMapSize, mSize);
            memcpy(buffer, mEncMap, copySize);
            EncodeMapReleaseBuffer(buffer);
        }
    }

    {
        AnalysisProfiler::Zone zone("AdvancedAnalysis::xrefs_database");
        XrefDelRange(mBase, mBase + mSize - 1);
        duint added = 0;
        const duint modBase = ModBaseFromAddr(mBase);
        const duint modSize = modBase ? ModSizeFromAddr(modBase) : 0;
        if(modBase && modSize)
        {
            // Batched typed insert (same entry point XrefsAnalysis uses):
            // XrefAdd() per reference re-disassembles the source instruction
            // and re-acquires the cross-reference lock for every single edge.
            // The stored type differs from XrefAdd's classification only for
            // LOOP instructions (DATA here, JMP there), so restore JMP for
            // those from the recorded loop flag.
            const duint modHash = ModHashFromAddr(modBase);
            const size_t batch = 32768;
            std::vector<XREF_EDGE> edges;
            std::vector<XREFTYPE> types;
            edges.reserve(batch);
            types.reserve(batch);
            auto flush = [&]()
            {
                if(!edges.empty())
                {
                    added += XrefAddMultiTyped(modBase, modSize, modHash, edges.data(), types.data(), duint(edges.size()));
                    edges.clear();
                    types.clear();
                }
            };
            for(const auto & vec : mXrefs)
            {
                for(const auto & xref : vec.second)
                {
                    if(!xref.valid)
                        continue;
                    edges.push_back({ xref.addr, xref.from });
                    types.push_back(xref.loop && xref.type == XREF_DATA ? XREF_JMP : xref.type);
                    if(edges.size() >= batch)
                        flush();
                }
            }
            flush();
        }
        else
        {
            // Not a module region: keep the historical per-reference path.
            for(const auto & vec : mXrefs)
            {
                for(const auto & xref : vec.second)
                {
                    if(xref.valid)
                    {
                        XrefAdd(xref.addr, xref.from);
                        added++;
                    }
                }
            }
        }
        AnalysisProfiler::add("xrefs_added", added);
    }

    {
        AnalysisProfiler::Zone zone("AdvancedAnalysis::functions_database");
        FunctionClear(false);
        for(const auto & function : mFunctions)
        {
            duint start = ~0;
            duint end = 0;
            duint icount = 0;
            for(const auto & node : function.nodes)
            {
                icount += node.second.icount;
                start = std::min(node.second.start, start);
                end = std::max(node.second.end, end);
            }
            if(!FunctionAdd(start, end, false, icount))
            {
                FunctionDelete(start);
                FunctionDelete(end);
                FunctionAdd(start, end, false, icount);
            }
        }
        AnalysisProfiler::add("functions_added", mFunctions.size());
    }
    GuiUpdateAllViews();
    session.end();
}

void AdvancedAnalysis::analyzeFunction(duint entryPoint, bool writedata)
{
    const uint64_t functionStartTicks = AnalysisProfiler::ticks();
    //BFS through the disassembly starting at entryPoint
    CFGraph graph(entryPoint, mDump);
    // Flat FIFO queue (vector + head index) instead of std::queue's deque.
    std::vector<duint> queue;
    size_t queueHead = 0;
    mEntryPoints.insert(entryPoint);
    queue.push_back(graph.entryPoint);
    while(queueHead < queue.size())
    {
        auto start = queue[queueHead++];
        // Already visited or out of range. Every in-range start that gets
        // processed ends its block walk with graph.AddNode(), so presence in
        // graph.nodes is exactly the old visited-set membership -- without
        // maintaining (and allocating) a second hash set per function.
        if(!inRange(start) || graph.nodes.count(start))
            continue;

        CFNode node(graph.entryPoint, start, start);
        while(true)
        {
            node.icount++;
            const duint addr = node.end;
            const size_t offset = size_t(addr - mBase);
            // Decode cache: the first visit decodes and fills it, later
            // candidate functions reaching the same instruction reuse it.
            // node.end is always in range here (the block start was checked,
            // and the walk only advances while the next address is in range).
            size_t instrSize = 0;
            uint8_t kind = 0;
            duint dest1 = 0;
            duint dest2 = 0;
            if(offset < mInstrCache.size())
            {
                const uint8_t packed = mInstrCache[offset];
                instrSize = packed >> 4;
                kind = uint8_t(packed & 0xF);
            }
            if(!instrSize)
            {
                if(!mZydis.Decode(addr, translateAddr(addr)))
                {
                    if(writedata)
                        mEncMap[offset] = (uint8_t)enc_byte;
                    // If the next byte would be out of the memory range finish this node
                    if(!inRange(addr + 1))
                    {
                        graph.AddNode(node);
                        break;
                    }
                    node.end++;
                    continue;
                }
                instrSize = mZydis.Size();
                // If the memory range doesn't fit the entire instruction
                // mark it as bytes and finish this node
                if(!inRange(addr + instrSize - 1))
                {
                    duint remainingSize = mBase + mSize - addr;
                    memset(&mEncMap[offset], (uint8_t)enc_byte, remainingSize);
                    graph.AddNode(node);
                    break;
                }
                if(mZydis.IsRet())
                    kind = CachedRet;
                else if(mZydis.IsJump() || mZydis.IsLoop())
                {
                    kind = CachedJump;
                    dest1 = (duint)mZydis.BranchDestination();
                    dest2 = mZydis.GetId() != ZYDIS_MNEMONIC_JMP ? addr + instrSize : 0;
                }
                else if(mZydis.IsCall())
                {
                    kind = CachedCall;
                    dest1 = (duint)mZydis.BranchDestination();
                }
                if(offset < mInstrCache.size())
                {
                    mInstrCache[offset] = uint8_t((std::min<size_t>(instrSize, 15) << 4) | kind);
                    if(kind == CachedJump || kind == CachedCall)
                        mBranchCache.emplace(addr, CachedBranch{ dest1, dest2 });
                }
            }
            else if(kind == CachedJump || kind == CachedCall)
            {
                auto found = mBranchCache.find(addr);
                if(found != mBranchCache.end())
                {
                    dest1 = found->second.dest1;
                    dest2 = found->second.dest2;
                }
            }
            if(writedata)
            {
                mEncMap[offset] = (uint8_t)enc_code;
                memset(&mEncMap[offset + 1], (uint8_t)enc_middle, instrSize - 1);
            }
            if(kind == CachedJump) //jump
            {
                //set the branch destinations
                node.brtrue = dest1;
                node.brfalse = dest2;

                //add node to the function graph
                graph.AddNode(node);

                //enqueue branch destinations
                if(node.brtrue)
                    queue.push_back(node.brtrue);
                if(node.brfalse)
                    queue.push_back(node.brfalse);

                break;
            }
            if(kind == CachedCall) //call
            {
                //TODO: handle no return
                if(inRange(dest1) && mEntryPoints.find(dest1) == mEntryPoints.end())
                    mCandidateEPs.insert(dest1);
            }
            if(kind == CachedRet) //return
            {
                node.terminal = true;
                graph.AddNode(node);
                break;
            }
            // If this instruction finishes the memory range, end the loop for this entry point
            if(!inRange(addr + instrSize))
            {
                graph.AddNode(node);
                break;
            }
            node.end = addr + instrSize;
        }
    }
    AnalysisProfiler::function(entryPoint, AnalysisProfiler::ticks() - functionStartTicks, graph.nodes.size(), 0);
    // Move, don't copy: a deep copy of the graph re-allocates every node of
    // the hash maps for every analysed function.
    mFunctions.push_back(std::move(graph));
}


void AdvancedAnalysis::linearXrefPass()
{
    dputs("Starting xref analysis...");
    auto ticks = GetTickCount();

    for(auto addr = mBase; addr < mBase + mSize;)
    {
        if(!mZydis.Decode(addr, translateAddr(addr)))
        {
            addr++;
            continue;
        }
        addr += mZydis.Size();

        XREF xref;
        xref.valid = true;
        xref.addr = 0;
        xref.from = (duint)mZydis.Address();
        for(auto i = 0; i < mZydis.OpCount(); i++)
        {
            auto dest = (duint)mZydis.ResolveOpValue(i, [](ZydisRegister) -> uint64_t
            {
                return 0;
            });
            if(inRange(dest))
            {
                xref.addr = dest;
                break;
            }
        }
        if(xref.addr)
        {
            if(mZydis.IsCall())
                xref.type = XREF_CALL;
            else if(mZydis.IsJump())
                xref.type = XREF_JMP;
            else
                xref.type = XREF_DATA;
            xref.loop = mZydis.IsLoop();

            // One hash lookup per xref: operator[] default-constructs the
            // vector in place (the old code did find() + a second operator[]
            // lookup plus a temporary vector allocation/assignment).
            mXrefs[xref.addr].push_back(xref);
        }
    }

    dprintf("%d xrefs found in %ums!\n", int(mXrefs.size()), GetTickCount() - ticks);
}

void AdvancedAnalysis::findInvalidXrefs()
{
    for(auto & vec : mXrefs)
    {
        duint jmps = 0, calls = 0;
        duint addr = vec.first;
        auto desttype = mEncMap[vec.first - mBase];
        for(auto & xref : vec.second)
        {
            auto type = mEncMap[xref.from - mBase];
            if(desttype == enc_code && type != enc_unknown && type != enc_code)
                xref.valid = false;
            else if(desttype == enc_middle)
                xref.valid = false;
        }
    }
}

bool isFloatInstruction(ZydisMnemonic opcode)
{
    switch(opcode)
    {
    case ZYDIS_MNEMONIC_FLD:
    case ZYDIS_MNEMONIC_FST:
    case ZYDIS_MNEMONIC_FSTP:
    case ZYDIS_MNEMONIC_FADD:
    case ZYDIS_MNEMONIC_FSUB:
    case ZYDIS_MNEMONIC_FSUBR:
    case ZYDIS_MNEMONIC_FMUL:
    case ZYDIS_MNEMONIC_FDIV:
    case ZYDIS_MNEMONIC_FDIVR:
    case ZYDIS_MNEMONIC_FCOM:
    case ZYDIS_MNEMONIC_FCOMP:

        return true;
    default:
        return false;
    }
}

void AdvancedAnalysis::writeDataXrefs()
{
    for(auto & vec : mXrefs)
    {
        for(auto & xref : vec.second)
        {
            if(xref.type == XREF_DATA && xref.valid)
            {
                if(!mZydis.Decode(xref.from, translateAddr(xref.from)))
                {
                    xref.valid = false;
                    continue;
                }
                auto opcode = mZydis.GetId();
                bool isfloat = isFloatInstruction(opcode);
                for(auto i = 0; i < mZydis.OpCount(); i++)
                {
                    auto & op = mZydis[i];
                    ENCODETYPE type = enc_unknown;

                    //Todo: Analyze op type and set correct type
                    if(op.type == ZYDIS_OPERAND_TYPE_MEMORY)
                    {
                        duint size = op.size / 8;
                        duint offset = xref.addr - mBase;
                        switch(op.size)
                        {
                        case 8:
                            type = enc_byte;
                            break;
                        case 16:
                            type = enc_word;
                            break;
                        case 32:
                            type = isfloat ? enc_real4 : enc_dword;
                            break;
                        case 48:
                            type = enc_fword;
                            break;
                        case 64:
                            type = isfloat ? enc_real8 : enc_qword;
                            break;
                        case 80:
                            type = isfloat ? enc_real10 : enc_tbyte;
                            break;
                        case 128:
                            type = enc_oword;
                            break;
                        case 256:
                            type = enc_ymmword;
                            break;
                        case 512:
                            type = enc_zmmword;
                            break;
                        default:
                            // Unusual operand size (e.g. a masked/odd-width
                            // operand): mark the first byte as a plain byte
                            // instead of hitting __debugbreak() and killing
                            // the whole analysis on AVX-512-era binaries.
                            type = enc_byte;
                            break;
                        }
                        if(size == 0) //sub-byte operand: nothing to mark (and size-1 would underflow below)
                            continue;
                        if(size == 1)
                        {
                            mEncMap[offset] = (uint8_t)type;
                        }
                        else
                        {
                            // Check if the entire referenced data fits into the memory range
                            if((offset + size) <= mSize)
                            {
                                mEncMap[offset] = (uint8_t)type;
                                memset(mEncMap + offset + 1, (uint8_t)enc_middle, size - 1);
                            }
                            else
                            {
                                // If it doesn't fit, mark the remaining places as bytes.
                                // NOTE: this must be capped at the buffer end;
                                // the historical code used the full operand
                                // size here and wrote past mEncMap.
                                duint remainingSize = mSize - offset;
                                memset(mEncMap + offset, (uint8_t)enc_byte, remainingSize);
                            }
                        }
                    }
                }
            }
        }
    }
}

void AdvancedAnalysis::findFuzzyEntryPoints()
{
    mCandidateEPs.reserve(mFuzzyEPs.size());
    for(const auto & entryPoint : mFuzzyEPs)
    {
        mCandidateEPs.insert(entryPoint);
    }
}

void AdvancedAnalysis::findEntryPoints()
{
    duint modbase = ModBaseFromAddr(mBase);
    if(modbase)
    {
        apienumexports(modbase, [&](duint Base, const char* Module, const char* Name, duint Address)
        {
            // If within limits...
            if(inRange(Address))
            {
                mCandidateEPs.insert(Address);
            }
        });
    }


    for(const auto & vec : mXrefs)
    {
        duint jmps = 0, calls = 0;
        duint addr = vec.first;
        for(const auto & xref : vec.second)
        {
            if(xref.type == XREF_CALL)
                calls++;
            else if(xref.type == XREF_JMP)
                jmps++;
        }
        if(calls >= 1 && jmps + calls > 1)
            mCandidateEPs.insert(addr);
        else if(calls >= 1)
            mFuzzyEPs.insert(addr);
    }
}

void AdvancedAnalysis::analyzeCandidateFunctions(bool writedata)
{
    std::unordered_set<duint> pendingEPs;
    while(true)
    {
        pendingEPs.clear();
        if(mCandidateEPs.size() == 0)
            return;
        pendingEPs.reserve(mCandidateEPs.size());
        for(const auto & entryPoint : mCandidateEPs)
        {
            pendingEPs.insert(entryPoint);
        }
        mCandidateEPs.clear();

        for(const auto & entryPoint : pendingEPs)
        {
            if(mEntryPoints.find(entryPoint) == mEntryPoints.end())
            {
                analyzeFunction(entryPoint, true);
            }
        }
    }

}
