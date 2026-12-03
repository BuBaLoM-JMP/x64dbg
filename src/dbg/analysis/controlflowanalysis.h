#ifndef _CONTROLFLOWANALYSIS_H
#define _CONTROLFLOWANALYSIS_H

#include "_global.h"
#include "analysis.h"
#include "analysis_profiler.h"
#include "addrinfo.h"
#include <functional>
#include <unordered_set>

class ControlFlowAnalysis : public Analysis
{
public:
    ControlFlowAnalysis(duint base, duint size, bool exceptionDirectory);
    void Analyse() override;
    void SetMarkers() override;

private:
    struct BasicBlock
    {
        duint start;
        duint end;
        duint left;
        duint right;
        duint function;

        BasicBlock()
            : BasicBlock(0, 0, 0, 0)
        {
        }

        BasicBlock(duint start, duint end, duint left, duint right)
            : start(start),
              end(end),
              left(std::min(left, right)),
              right(std::min(left, right)),
              function(0)
        {
        }

        String toString() const
        {
            return StringUtils::sprintf("start:%p,end:%p,left:%p,right:%p,func:%p", start, end, left, right, function);
        }
    };

    typedef std::unordered_set<duint> UintSet;

    duint mModuleBase = 0;

    // Profiling counters (cheap locals, reported once per run).
    uint64_t mDecodedStarts = 0;
    uint64_t mDecodedBlocks = 0;
    uint64_t mDecodeFailures = 0;

    // Decode cache filled by BasicBlockStarts. BasicBlocks walks it instead of
    // decoding the whole module a second time; the linear sweep already saw
    // every instruction, so only branch/terminator details are kept aside.
    enum CachedKind : uint8_t
    {
        CachedRet = 1 << 0,
        CachedJump = 1 << 1,
        CachedCall = 1 << 2,
        CachedFilling = 1 << 3,
    };

    struct CachedBranch
    {
        duint dest1;
        duint dest2;
        uint8_t kind;
    };

    // Packed per-offset decode cache: high nibble = instruction length (x86
    // instructions are at most 15 bytes), low nibble = CachedKind flags.
    // 0 means "not decoded yet".
    std::vector<uint8_t> mInstrCache;
    std::unordered_map<duint, CachedBranch> mBranchCache;

    UintSet mBlockStarts;
    UintSet mFunctionStarts;
    std::unordered_map<duint, BasicBlock> mBlocks; //start of block -> block
    std::unordered_map<duint, UintSet> mParentMap; //start child -> parents
    std::unordered_map<duint, std::vector<duint>> mFunctions; //function start -> function block starts
    std::vector<Range> mFunctionRanges; //function start -> function range TODO: smarter stuff with overlapping ranges

    void BasicBlockStarts();
    void BasicBlocks();
    void Functions();
    void FunctionRanges();
    void insertBlock(const BasicBlock & block);
    const BasicBlock* findBlock(duint start) const;
    void insertParent(duint child, duint parent);
    const UintSet* findParents(duint child) const;
    duint findFunctionStart(const BasicBlock* block, const UintSet* parents) const;
    static String blockToString(const BasicBlock* block);
    duint getReferenceOperand() const;

#ifdef _WIN64
    std::vector<RUNTIME_FUNCTION> mRuntimeFunctions;
#endif // _WIN64
};

#endif //_CONTROLFLOWANALYSIS_H