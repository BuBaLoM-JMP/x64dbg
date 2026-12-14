#pragma once

// Heuristic code/data classifier for x86-64 images.
//
// The engine works on a plain memory snapshot and does not touch the debugger
// database, the GUI or the process. This keeps it unit-testable on synthetic
// byte streams and reusable by the analysis passes (HeuristicsAnalysis).
//
// Two problems are solved:
//
//   * dead code: executable bytes that look like real code (instruction-like,
//     terminators, prologues, alignment, references) but are not reachable from
//     any anchor (entry point, exports, exception directory, data pointers,
//     resolved jump tables, ...). x64dbg's classic analysis only counts these
//     blocks; the engine classifies them with a confidence score.
//
//   * obfuscated / morphed code: opaque predicates (a conditional branch whose
//     flags are locally provable), jumps over junk, call/pop get-PC thunks,
//     push/ret transfers, dead stores, useless identity instructions
//     (mov reg,reg / lea reg,[reg] / push+pop of one register / ...), trivial
//     jumps to the next instruction and branches into the middle of an
//     already decoded instruction. Switch jump tables reached through a
//     register (movsxd reg, [table+idx*4]; add reg, base; jmp reg) are
//     resolved as anchors so their case blocks are not reported dead.
//
// The engine is intentionally conservative: a region is reported as dead code
// only when several independent code features agree, because arbitrary x86-64
// data decodes into valid instructions very often.

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <zydis_wrapper.h>

namespace DisasmHeuristics
{
    using Address = uint64_t;

    // Half-open address range [start, end).
    struct Range
    {
        Address start = 0;
        Address end = 0;
        bool executable = false;
        // Set by the engine when the sampled byte entropy of the range is
        // at/above the packed threshold (compressed/encrypted payload,
        // e.g. a SteamStub section): such ranges are not scanned for dead
        // code islands and receive no findings, because decoding ciphertext
        // as instructions only produces noise.
        bool packed = false;

        Range() = default;
        Range(Address start, Address end, bool executable = false)
            : start(start), end(end), executable(executable)
        {
        }

        size_t size() const
        {
            return end > start ? size_t(end - start) : 0;
        }
    };

    enum class RegionKind : uint8_t
    {
        DeadCode,       // plausible unreachable code
        Junk,           // bytes skipped by an unconditional jump
        Overlap,        // bytes that start in the middle of an instruction
    };

    struct Region
    {
        Address start = 0;
        Address end = 0;
        RegionKind kind = RegionKind::DeadCode;
        double confidence = 0.0;      // 0..1, dead code only
        uint32_t instructionCount = 0;
        std::string reason;           // short human readable evidence list
    };

    enum class FindingType : uint8_t
    {
        OpaquePredicateTaken,     // conditional branch is always taken
        OpaquePredicateNotTaken,  // conditional branch is never taken
        CallPopGetPc,             // call $+5 / pop reg
        PushRet,                  // push imm/reg followed by ret
        DeadStore,                // register written again before any read
        OverlappingInstruction,   // a branch target points inside an instruction
        JumpOverJunk,             // unconditional jump skips non-code bytes
        UselessInstruction,       // identity instruction injected by a morphing pass
        JumpToNext,               // branch whose target is the following instruction
    };

    struct Finding
    {
        Address address = 0;
        Address related = 0; // second address of interest (e.g. the overwriting instruction)
        FindingType type = FindingType::OpaquePredicateTaken;
        std::string detail;
    };

    struct Options
    {
        bool detectDeadCode = true;
        bool detectObfuscation = true;

        // Treat pointer-sized values in non-executable ranges that point into
        // an executable range as weak code anchors (vtables, callbacks, ...).
        bool scanDataPointers = true;
        // Treat RIP-relative and immediate references from reachable code
        // that point into an executable range as weak code anchors. This
        // covers function addresses materialized with lea/mov imm and stored
        // into tables (stack registration tables, callback slots); without
        // it such helpers look like dead code.
        bool followCodeRefs = true;
        // Follow simple absolute jump tables found at indirect jumps.
        bool followJumpTables = true;

        // Minimum evidence score for a dead code island (0..1).
        double deadCodeThreshold = 0.60;

        // Bytes skipped by an unconditional jump larger than this are not
        // considered junk. Small skips are the anti-disassembly idiom; large
        // ones are normally compiler-generated alternative code paths.
        size_t maxJunkRun = 16;

        // Safety limits for pathological images.
        size_t maxPointerAnchors = 200000;
        size_t maxJumpTableEntries = 4096;
        size_t maxDeadIslandInstructions = 1024;
    };

    struct Statistics
    {
        size_t bytes = 0;
        size_t executableBytes = 0;
        size_t anchors = 0;
        size_t weakAnchors = 0;
        size_t jumpTableTargets = 0;
        size_t reachableInstructions = 0;
        size_t reachableBytes = 0;
        size_t overlapSeeds = 0;
        size_t deadRegions = 0;
        size_t deadBytes = 0;
        size_t junkBytes = 0;
        size_t findings = 0;
    };

    struct Result
    {
        std::vector<Region> regions;      // sorted by start
        std::vector<Finding> findings;    // sorted by address
        std::vector<Address> functionEntries; // sorted, decoded anchor starts
        Statistics stats;

        void clear()
        {
            regions.clear();
            findings.clear();
            functionEntries.clear();
            stats = Statistics();
        }

        bool empty() const
        {
            return regions.empty() && findings.empty();
        }
    };

    const char* RegionKindName(RegionKind kind);
    const char* FindingTypeName(FindingType type);

    class Engine
    {
    public:
        // `ranges` describe the image layout. Only ranges with executable ==
        // true are disassembled. When no range is executable, the whole
        // [base, base + size) range is treated as executable.
        Engine(const uint8_t* data, size_t size, Address base,
               const std::vector<Range>& ranges, const Options& options = Options());
        Engine(const Engine &) = delete;
        Engine & operator=(const Engine &) = delete;

        Result Analyze(const std::vector<Address>& anchors);

        // Exposed for tests and diagnostics.
        bool InRange(Address address) const;
        bool IsExecutable(Address address) const;
        bool DecodeAt(Address address, uint8_t* length, uint8_t* flags) const;

        // Instruction flags stored in the decode cache.
        enum InstructionFlag : uint8_t
        {
            InsnCall = 1 << 0,
            InsnJump = 1 << 1, // unconditional
            InsnCond = 1 << 2, // conditional jump / loop
            InsnTerm = 1 << 3, // ret/int/iret/ud2/hlt/...
        };

    private:
        struct Decoded
        {
            uint8_t length = 0;
            uint8_t flags = 0;
            Address target = 0;        // direct branch target, 0 if none
            bool hasTarget = false;
            bool indirect = false;     // branch through register/memory
            bool repeat = false;

            bool valid() const
            {
                return length != 0;
            }
        };

        struct IslandInfo
        {
            Address end = 0;
            uint32_t instructionCount = 0;
            bool hasTerminator = false;
            bool hasPrologue = false;
            bool hasEpilogue = false;
            bool hasReference = false;
            bool hasCall = false;
            bool hasUnusual = false;
            bool endsAtBoundary = false;
            bool startsAtRangeBoundary = false;
            bool aligned = false;
            double fillingRatio = 0.0;
        };

        // Per-offset decode cache. 0 = not decoded yet, kInvalid = invalid.
        // Valid entries are uint8_t(length | flags << 4) with length in 1..15,
        // so a zero low nibble can only mean invalid.
        static const uint8_t kInvalid = 0xF0;
        mutable std::vector<uint8_t> mDecode;
        mutable Zydis mZydis;
        const uint8_t* mData;
        size_t mSize;
        Address mBase;
        std::vector<Range> mRanges;
        bool mAllExecutable = false;
        Options mOptions;

        // Byte coverage during the run.
        enum Cover : uint8_t
        {
            CoverNone = 0,
            CoverReachable = 1,
            CoverDead = 2,
            CoverJunk = 3,
            CoverScanned = 4, // low-confidence island, do not report or re-walk
        };
        std::vector<uint8_t> mCover;
        std::vector<uint64_t> mStartBits; // instruction start bitmap

        struct ReachableInstruction
        {
            Address address;
            Address target;
            uint8_t length;
            uint8_t flags;
            bool hasTarget;
        };
        std::vector<ReachableInstruction> mReachable;
        std::vector<Address> mTargets;   // all direct branch/call targets
        std::vector<Address> mDataRefs;  // RIP-relative/immediate in-image refs
        std::vector<Address> mBlockStarts; // sorted, addresses where a new basic block starts

        Result mResult;

        bool decode(Address address, Decoded & decoded) const;
        void markStart(Address address);
        bool isStart(Address address) const;
        void markCover(Address address, size_t length, Cover cover);

        bool anchorAllowed(Address address) const;
        bool isBlockStart(Address address) const;
        bool isPacked(Address address) const;

        void collectPointerAnchors(std::vector<Address> & anchors);
        void collectReferences(Address address, const Decoded & decoded);
        void resolveJumpTargets(Address address, const Decoded & decoded, std::vector<Address> & targets);
        void resolveRegisterJumpTargets(Address address, std::vector<Address> & targets);
        void traverse(std::vector<Address> anchors);

        void detectJunkOverJumps();
        void scanDeadCode();
        bool evaluateIsland(Address start, IslandInfo & island) const;
        double scoreIsland(const IslandInfo & island) const;
        void detectObfuscation();

        void addFinding(Address address, FindingType type, const std::string & detail);
        void addRegion(Address start, Address end, RegionKind kind, double confidence,
                       uint32_t instructionCount, const std::string & reason);
        void sortResult();
    };
}
