#ifndef _CONTROLFLOWANALYSIS_H
#define _CONTROLFLOWANALYSIS_H

#include "_global.h"
#include "analysis.h"
#include "analysis_profiler.h"
#include "addrinfo.h"
#include <functional>
#include <unordered_set>
#include <utility>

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
    // Per-child parent list. Only the diagnostic/legacy path keeps this view; the
    // default path groups the flat mEdges list instead.
    typedef std::vector<duint> UintList;
    // CFG edge (child, parent) as appended by BasicBlocks. Functions() groups
    // them once into parent indices; mParentMap is only built for the diagnostic
    // and legacy paths.
    typedef std::pair<duint, duint> Edge;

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
    UintSet mSeededFunctionStarts; // subset of mFunctionStarts validated via data pointers
    std::vector<Range> mExecutableSections; //VA ranges of executable sections (for range computation)
    std::unordered_map<duint, BasicBlock> mBlocks; //start of block -> block
    std::vector<Edge> mEdges; //child -> parent, appended in CFG discovery order
    bool mBuildParentMap = false; //legacy/verify diagnostics need per-child lists
    size_t mParentCount = 0; //distinct children with incoming edges (profiler counter)
    std::unordered_map<duint, UintList> mParentMap; //start child -> parents (diagnostics only)
    std::unordered_map<duint, std::vector<duint>> mFunctions; //function start -> function block starts
    std::vector<Range> mFunctionRanges; //function start -> function range TODO: smarter stuff with overlapping ranges

    void BasicBlockStarts();
    void seedDataPointerStarts();
    bool isTrustedFunctionStart(duint addr) const;
    void BasicBlocks();
    void Functions();
    // Dense implementation of Functions(): same algorithm and iteration order,
    // but blocks/edges are resolved once into flat arrays instead of walking the
    // node-based hash maps on every edge.
    void FunctionsDense();
    // Historical implementation, kept for A/B measurements and the parity check
    // (X64DBG_ANALYSIS_LEGACY_FUNCS / X64DBG_ANALYSIS_VERIFY_FUNCS).
    void FunctionsLegacy(bool quiet = false);
    // Runs both implementations and compares their complete output.
    void VerifyFunctions();
    void FunctionRanges();
    void insertBlock(const BasicBlock & block);
    bool inExecutableSection(duint addr) const;
    const BasicBlock* findBlock(duint start) const;
    void insertParent(duint child, duint parent);
    const UintList* findParents(duint child) const;
    duint findFunctionStart(const BasicBlock* block, const UintList* parents) const;
    static String blockToString(const BasicBlock* block);
    duint getReferenceOperand() const;

#ifdef _WIN64
    std::vector<RUNTIME_FUNCTION> mRuntimeFunctions;
    std::unordered_map<duint, duint> mRuntimeEnds; //runtime function start VA -> exclusive end VA
#endif // _WIN64
};

#endif //_CONTROLFLOWANALYSIS_H